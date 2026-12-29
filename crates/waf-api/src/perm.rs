//! Danh mục quyền và vai trò hệ thống.

use serde::Serialize;
use utoipa::ToSchema;

pub const PLATFORM: &str = "platform";
pub const RESELLER: &str = "reseller";
pub const CLIENT: &str = "client";

#[derive(Serialize, ToSchema, Clone, Copy)]
pub struct Permission {
    #[schema(example = "sites.write")]
    pub key: &'static str,
    pub label: &'static str,
    /// Loại tổ chức được phép có quyền này.
    pub kinds: &'static [&'static str],
}

const ALL: &[&str] = &[PLATFORM, RESELLER, CLIENT];
const UPPER: &[&str] = &[PLATFORM, RESELLER];
const ONLY: &[&str] = &[PLATFORM];

const fn p(key: &'static str, label: &'static str, kinds: &'static [&'static str]) -> Permission {
    Permission { key, label, kinds }
}

pub const PERMISSIONS: &[Permission] = &[
    p("orgs.read", "Xem đại lý và khách hàng", UPPER),
    p("orgs.write", "Quản lý đại lý và khách hàng", UPPER),
    p("plans.read", "Xem gói dịch vụ", UPPER),
    p("plans.write", "Quản lý gói dịch vụ", UPPER),
    p("branding.write", "Tuỳ biến thương hiệu", UPPER),
    p("users.read", "Xem người dùng", ALL),
    p("users.write", "Quản lý người dùng và vai trò", ALL),
    p("sites.read", "Xem website và chứng chỉ", ALL),
    p("sites.write", "Quản lý website và chứng chỉ", ALL),
    p("rules.read", "Xem quy tắc bảo vệ", ALL),
    p("rules.write", "Quản lý quy tắc bảo vệ", ALL),
    p("events.read", "Xem sự kiện và thống kê", ALL),
    p("webhooks.write", "Quản lý cảnh báo webhook", ALL),
    p("apikeys.write", "Tạo khoá API", ALL),
    p("audit.read", "Xem nhật ký hoạt động", ALL),
    p("nodes.read", "Xem gateway", ONLY),
    p("nodes.write", "Quản lý gateway", ONLY),
    p(
        "domains.override",
        "Duyệt tên miền không cần xác minh DNS",
        ONLY,
    ),
];

pub fn allowed(kind: &str, key: &str) -> bool {
    PERMISSIONS
        .iter()
        .any(|p| p.key == key && p.kinds.contains(&kind))
}

/// (loại tổ chức, tên, mô tả, quyền). `*` là mọi quyền hợp lệ của loại đó.
pub const SYSTEM_ROLES: &[(&str, &str, &str, &[&str])] = &[
    (
        PLATFORM,
        "Quản trị cấp cao",
        "Toàn quyền trên hệ thống",
        &["*"],
    ),
    (
        PLATFORM,
        "Kỹ thuật",
        "Vận hành website, quy tắc và gateway",
        &[
            "orgs.read",
            "plans.read",
            "users.read",
            "sites.read",
            "sites.write",
            "rules.read",
            "rules.write",
            "events.read",
            "webhooks.write",
            "apikeys.write",
            "nodes.read",
            "nodes.write",
            "domains.override",
        ],
    ),
    (
        PLATFORM,
        "Kinh doanh",
        "Quản lý đại lý, khách hàng và gói dịch vụ",
        &[
            "orgs.read",
            "orgs.write",
            "plans.read",
            "plans.write",
            "users.read",
            "users.write",
            "sites.read",
            "events.read",
        ],
    ),
    (
        PLATFORM,
        "Kiểm soát",
        "Chỉ xem, gồm cả nhật ký hoạt động",
        &[
            "orgs.read",
            "plans.read",
            "users.read",
            "sites.read",
            "rules.read",
            "events.read",
            "audit.read",
            "nodes.read",
        ],
    ),
    (
        RESELLER,
        "Chủ đại lý",
        "Toàn quyền trong phạm vi đại lý",
        &["*"],
    ),
    (
        RESELLER,
        "Kỹ thuật đại lý",
        "Vận hành website của khách hàng",
        &[
            "orgs.read",
            "sites.read",
            "sites.write",
            "rules.read",
            "rules.write",
            "events.read",
            "webhooks.write",
            "apikeys.write",
        ],
    ),
    (
        RESELLER,
        "Kinh doanh đại lý",
        "Quản lý khách hàng và gói",
        &[
            "orgs.read",
            "orgs.write",
            "plans.read",
            "plans.write",
            "users.read",
            "users.write",
            "sites.read",
        ],
    ),
    (
        RESELLER,
        "Người xem",
        "Chỉ xem",
        &[
            "orgs.read",
            "plans.read",
            "users.read",
            "sites.read",
            "rules.read",
            "events.read",
        ],
    ),
    (CLIENT, "Chủ sở hữu", "Toàn quyền trong tổ chức", &["*"]),
    (
        CLIENT,
        "Quản trị website",
        "Quản lý website và quy tắc",
        &[
            "sites.read",
            "sites.write",
            "rules.read",
            "rules.write",
            "events.read",
            "webhooks.write",
            "apikeys.write",
        ],
    ),
    (
        CLIENT,
        "Phân tích an ninh",
        "Xử lý sự kiện và quy tắc",
        &["sites.read", "rules.read", "rules.write", "events.read"],
    ),
    (
        CLIENT,
        "Người xem",
        "Chỉ xem",
        &["sites.read", "rules.read", "events.read"],
    ),
];

pub fn expand(kind: &str, perms: &[&str]) -> Vec<String> {
    PERMISSIONS
        .iter()
        .filter(|p| p.kinds.contains(&kind) && (perms.contains(&"*") || perms.contains(&p.key)))
        .map(|p| p.key.to_owned())
        .collect()
}

pub const FEATURES: &[(&str, &str)] = &[
    ("custom_rules", "Quy tắc tuỳ chỉnh"),
    ("rate_limiting", "Giới hạn tần suất"),
    ("bot_protection", "Chống bot và chế độ đang bị tấn công"),
    ("geo_blocking", "Chặn theo quốc gia"),
    ("acme", "Chứng chỉ tự động"),
    ("webhooks", "Cảnh báo webhook"),
    ("api_access", "Truy cập API"),
    ("threat_intel", "Chặn IP xấu theo nguồn dữ liệu"),
    ("white_label", "Tuỳ biến thương hiệu"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_roles_only_use_permissions_of_their_kind() {
        for (kind, name, _, perms) in SYSTEM_ROLES {
            for p in perms.iter().filter(|p| **p != "*") {
                assert!(allowed(kind, p), "{name}: {p}");
            }
        }
        assert!(!expand(CLIENT, &["*"])
            .iter()
            .any(|p| p.starts_with("nodes") || p.starts_with("orgs")));
    }
}
