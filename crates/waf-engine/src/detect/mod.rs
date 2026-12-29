//! Các bộ phát hiện. Mỗi hàm nhận một giá trị đã giải mã và trả về độ tin cậy 0-100.

pub mod inject;
pub mod request;
pub mod sqli;
pub mod xss;

/// Regex tĩnh, biên dịch một lần. Crate `regex` chạy tuyến tính nên không bị ReDoS.
macro_rules! rx {
    ($p:expr) => {{
        static R: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| $crate::detect::compile($p));
        &*R
    }};
}
pub(crate) use rx;

/// Biên dịch mẫu với `\w \d \s \b` theo ASCII.
///
/// Ranh giới từ Unicode buộc crate `regex` bỏ DFA khi gặp ký tự ngoài ASCII, chậm hơn hàng
/// chục lần với nội dung nhị phân hoặc tiếng Việt, đủ để bị lợi dụng gây quá tải.
pub(crate) fn compile(p: &str) -> regex::Regex {
    let mut out = String::with_capacity(p.len() * 2);
    let mut it = p.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('b') => out.push_str(r"(?-u:\b)"),
            Some('w') => out.push_str("[0-9A-Za-z_]"),
            Some('W') => out.push_str("[^0-9A-Za-z_]"),
            Some('d') => out.push_str("[0-9]"),
            Some('s') => out.push_str(r"[\t-\r \x{A0}]"),
            Some('S') => out.push_str(r"[^\t-\r \x{A0}]"),
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => {}
        }
    }
    regex::Regex::new(&out).expect("static regex")
}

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
