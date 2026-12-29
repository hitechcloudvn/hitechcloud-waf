//! Các bộ phát hiện. Mỗi hàm nhận một giá trị đã giải mã và trả về độ tin cậy 0-100.

pub mod inject;
pub mod request;
pub mod sqli;
pub mod xss;

/// Regex tĩnh, biên dịch một lần. Crate `regex` chạy tuyến tính nên không bị ReDoS.
macro_rules! rx {
    ($p:expr) => {{
        static R: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($p).expect("static regex"));
        &*R
    }};
}
pub(crate) use rx;

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub confidence: u8,
    pub rule_id: &'static str,
    pub message: &'static str,
}

impl Hit {
    pub fn new(confidence: u8, rule_id: &'static str, message: &'static str) -> Self {
        Self {
            confidence,
            rule_id,
            message,
        }
    }
}
