//! Đo thông lượng của engine theo loại nội dung, để phát hiện dữ liệu làm chậm bất thường.
//! `cargo run --release -p waf-engine --example throughput`

use std::time::Instant;
use waf_engine::{inspect, Request};

fn main() {
    let policy = waf_types::Policy::default();
    const N: usize = 1_000_000;
    let mut x = 88172645463325252u64;
    let mut random = Vec::with_capacity(N);
    while random.len() < N {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        random.extend(x.to_le_bytes());
    }
    let hex: String = random
        .iter()
        .take(N / 2)
        .map(|b| format!("{b:02x}"))
        .collect();
    let rep = |s: &str| s.repeat(N / s.len() + 1).into_bytes();
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "nhị phân, octet-stream",
            "application/octet-stream",
            random.clone(),
        ),
        (
            "nhị phân, form",
            "application/x-www-form-urlencoded",
            random,
        ),
        ("hex", "text/plain", hex.into_bytes()),
        ("chữ a", "text/plain", rep("a")),
        (
            "văn bản tiếng Việt",
            "text/plain",
            rep("Công ty chúng tôi cung cấp dịch vụ máy chủ và tên miền. "),
        ),
        (
            "HTML",
            "text/html",
            rep("<p class=\"x\">Xin chào & cảm ơn; <a href='/a?b=1'>xem</a></p>\n"),
        ),
        ("dấu <", "text/plain", rep("<")),
        ("dấu {{", "text/plain", rep("{{a")),
        ("dấu ${", "text/plain", rep("${a:")),
        ("dấu nháy", "text/plain", rep("' or \"")),
        ("mở ngoặc", "text/plain", rep("((")),
        ("dấu ;cat", "text/plain", rep(";cat ")),
        ("../", "text/plain", rep("../")),
        ("%25", "text/plain", rep("%25")),
        ("&#x26;", "text/plain", rep("&#x26;")),
        (
            "JSON nhiều khoá",
            "application/json",
            format!("[{}1]", "{\"a\":\"xin chào\"},".repeat(N / 20)).into_bytes(),
        ),
        (
            "form nhiều tham số",
            "application/x-www-form-urlencoded",
            rep("a=1&"),
        ),
        ("/* bình luận", "text/plain", rep("/*/")),
        ("XML", "application/xml", rep("<a b=\"c\">d</a>")),
    ];
    for (name, ct, body) in &cases {
        let headers = [("content-type".to_owned(), (*ct).to_owned())];
        let t = Instant::now();
        let v = inspect(
            &Request {
                method: "POST",
                path: "/api",
                query: "",
                headers: &headers,
                body,
            },
            &policy,
        );
        let s = t.elapsed().as_secs_f64();
        println!(
            "{name:<26}{:>8.1} MB/s  {:>7.0} ms/MB  {:?}",
            body.len() as f64 / 1e6 / s,
            s * 1e3 / (body.len() as f64 / 1e6),
            v.findings.iter().map(|f| f.rule_id).collect::<Vec<_>>()
        );
    }
}
