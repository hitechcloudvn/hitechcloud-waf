//! Engine phát hiện tấn công web. Không có I/O: nhận request, trả về phán quyết.

pub mod decode;
pub mod detect;
pub mod extract;
pub mod rules;

use detect::{inject, request, sqli, xss, Hit};
use extract::{Extracted, Input, Source};
use serde::Serialize;
use waf_types::{Category, Policy, Sensitivity};

/// Số byte tối đa của mỗi giá trị được phân tích; giá trị dài hơn được cắt thành đoạn chồng lấn.
const CHUNK: usize = 64 * 1024;
const OVERLAP: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    /// Đường dẫn thô, chưa giải mã.
    pub path: &'a str,
    /// Query string thô, không gồm `?`.
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub category: Category,
    pub rule_id: &'static str,
    pub message: &'static str,
    pub confidence: u8,
    pub location: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Verdict {
    /// Các phát hiện vượt ngưỡng, độ tin cậy giảm dần.
    pub findings: Vec<Finding>,
}

impl Verdict {
    pub fn is_attack(&self) -> bool {
        !self.findings.is_empty()
    }
    pub fn top(&self) -> Option<&Finding> {
        self.findings.first()
    }
}

/// Đường dẫn đã giải mã và gộp `//`, `/./`, `/../` để so khớp quy tắc.
pub fn normalize_path(raw: &str) -> String {
    let mut s = raw.to_owned();
    for _ in 0..3 {
        let d = decode::url_decode(s.as_bytes(), false);
        if d == s {
            break;
        }
        s = d;
    }
    let s = s.replace('\\', "/");
    let mut out: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            x => out.push(x),
        }
    }
    let tail = if s.ends_with('/') && !out.is_empty() {
        "/"
    } else {
        ""
    };
    format!("/{}{tail}", out.join("/"))
}

struct Collector<'a> {
    policy: &'a Policy,
    out: Vec<Finding>,
}

impl Collector<'_> {
    fn add(&mut self, category: Category, hit: Option<Hit>, location: &str, evidence: &str) {
        let Some(h) = hit else { return };
        let Some(th) = self.policy.sensitivity(category).threshold() else {
            return;
        };
        if h.confidence < th {
            return;
        }
        if let Some(f) = self.out.iter_mut().find(|f| f.category == category) {
            if f.confidence >= h.confidence {
                return;
            }
            *f = finding(category, h, location, evidence);
        } else {
            self.out.push(finding(category, h, location, evidence));
        }
    }

    fn on(&self, c: Category) -> bool {
        self.policy.sensitivity(c) != Sensitivity::Off
    }
}

fn finding(category: Category, h: Hit, location: &str, evidence: &str) -> Finding {
    Finding {
        category,
        rule_id: h.rule_id,
        message: h.message,
        confidence: h.confidence,
        location: location.to_owned(),
        evidence: evidence.chars().take(300).collect(),
    }
}

/// Chỉ gồm ký tự không thể tạo thành payload ở bất kỳ ngữ cảnh nào.
fn trivially_safe(v: &str) -> bool {
    v.len() < 16
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Header không phân tích vì giá trị do trình duyệt sinh hoặc là bí mật.
fn skip_header(n: &str) -> bool {
    matches!(
        n,
        "host"
            | "cookie"
            | "authorization"
            | "proxy-authorization"
            | "content-length"
            | "connection"
            | "accept"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "pragma"
            | "date"
            | "if-none-match"
            | "if-modified-since"
            | "sec-ch-ua"
            | "sec-ch-ua-platform"
            | "sec-ch-ua-mobile"
            | "sec-websocket-key"
            | "sec-websocket-extensions"
            | "sec-fetch-site"
            | "sec-fetch-mode"
            | "sec-fetch-dest"
            | "sec-fetch-user"
            | "upgrade-insecure-requests"
            | "etag"
            | "traceparent"
            | "tracestate"
    )
}

fn chunks(v: &str) -> Vec<&str> {
    if v.len() <= CHUNK {
        return vec![v];
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < v.len() {
        let mut end = (start + CHUNK).min(v.len());
        while !v.is_char_boundary(end) {
            end -= 1;
        }
        out.push(&v[start..end]);
        if end == v.len() {
            break;
        }
        start = end - OVERLAP;
        while !v.is_char_boundary(start) {
            start -= 1;
        }
    }
    out
}

fn scan(c: &mut Collector, input: &Input) {
    for whole in decode::variants(&input.value) {
        for v in chunks(&whole) {
            scan_value(c, input, v);
        }
    }
    // Tên tham số cũng do khách kiểm soát.
    if !trivially_safe(&input.name)
        && input.source != Source::Header
        && input.source != Source::Path
    {
        let loc = &input.location;
        for n in decode::variants(&input.name) {
            c.add(Category::NosqlInjection, inject::nosql(&n, ""), loc, &n);
            c.add(Category::CodeInjection, inject::code(&n), loc, &n);
            c.add(Category::Xss, xss::detect(&n), loc, &n);
            c.add(Category::Sqli, sqli::detect(&n), loc, &n);
            c.add(Category::Ssti, inject::ssti(&n), loc, &n);
            c.add(Category::PathTraversal, inject::traversal(&n), loc, &n);
            if input.value.is_empty() {
                c.add(Category::CommandInjection, inject::command(&n), loc, &n);
                c.add(Category::Ssrf, inject::ssrf(&n), loc, &n);
            }
        }
    }
}

fn scan_value(c: &mut Collector, input: &Input, v: &str) {
    if trivially_safe(v) {
        return;
    }
    let loc = input.location.as_str();
    let header = input.source == Source::Header;
    // User-Agent hợp lệ đầy dấu `;`, `(`, `/` nên chỉ giữ các dấu hiệu không mơ hồ.
    let limit = |h: Option<Hit>, min: u8| h.filter(|h| !header || h.confidence >= min);

    c.add(Category::CodeInjection, limit(inject::code(v), 80), loc, v);
    if c.on(Category::Sqli) {
        c.add(
            Category::Sqli,
            limit(
                sqli::detect(v),
                if input.name == "referer" { 97 } else { 82 },
            ),
            loc,
            v,
        );
    }
    if c.on(Category::Xss) {
        c.add(Category::Xss, limit(xss::detect(v), 84), loc, v);
    }
    c.add(
        Category::CommandInjection,
        limit(inject::command(v), 90),
        loc,
        v,
    );
    c.add(Category::Ssti, limit(inject::ssti(v), 86), loc, v);
    c.add(
        Category::PathTraversal,
        limit(inject::traversal(v), 86),
        loc,
        v,
    );
    c.add(Category::Xxe, inject::xxe(v), loc, v);
    c.add(Category::Scanner, request::oast(v), loc, v);
    if !header {
        c.add(Category::Ssrf, inject::ssrf(v), loc, v);
        c.add(
            Category::NosqlInjection,
            inject::nosql(&input.name, v),
            loc,
            v,
        );
        if input.source != Source::Body {
            c.add(Category::CrlfInjection, inject::crlf(v), loc, v);
        }
    }
}

/// Bỏ các phát hiện khớp ngoại lệ. Đường dẫn chứa `..` không bao giờ được miễn,
/// nếu không `/mien/../admin` sẽ mượn được ngoại lệ của `/mien/*`.
fn exclude(out: &mut Vec<Finding>, path: &str, policy: &Policy) {
    let paths = decode::variants(path);
    if paths
        .iter()
        .any(|p| p.contains("..") || p.contains(['\\', '\0', ';']) || p.contains("//"))
    {
        return;
    }
    let path = normalize_path(path);
    let on: Vec<_> = policy
        .exclusions
        .iter()
        .filter(|e| match e.path.strip_suffix('*') {
            Some(pre) => path.starts_with(pre),
            None => path == e.path,
        })
        .collect();
    out.retain(|f| {
        !on.iter().any(|e| {
            e.category.is_none_or(|c| c == f.category)
                && e.location.as_ref().is_none_or(|l| *l == f.location)
        })
    });
}

/// Kiểm tra toàn bộ request theo chính sách.
pub fn inspect(req: &Request, policy: &Policy) -> Verdict {
    let mut c = Collector {
        policy,
        out: Vec::new(),
    };
    let mut x = Extracted::default();
    x.query(req.query);
    let mut content_type = "";
    for (k, v) in req.headers {
        let k = k.to_ascii_lowercase();
        match k.as_str() {
            "cookie" => x.cookies(v),
            "content-type" => content_type = v,
            "user-agent" => c.add(
                Category::Scanner,
                request::scanner(v),
                "header:user-agent",
                v,
            ),
            _ => {}
        }
        if !skip_header(&k) {
            if k == "referer" {
                // Referer chứa URL trước đó; tách query để không coi cả URL là một giá trị.
                let (base, q) = v.split_once('?').unwrap_or((v, ""));
                x.push(Source::Header, "header", k.clone(), base.to_owned());
                for p in q.split('&').filter(|p| !p.is_empty()) {
                    let val = p.split_once('=').map_or(p, |(_, v)| v);
                    x.push(
                        Source::Header,
                        "header",
                        k.clone(),
                        decode::url_decode(val.as_bytes(), true),
                    );
                }
            } else {
                x.push(Source::Header, "header", k, v.clone());
            }
        }
    }
    x.body(content_type, req.body);

    c.add(
        Category::ProtocolViolation,
        request::method(req.method),
        "method",
        req.method,
    );
    if x.overflow {
        c.add(
            Category::ProtocolViolation,
            Some(Hit::new(
                60,
                "PROTO-OVERFLOW",
                "Quá nhiều tham số hoặc lồng quá sâu",
            )),
            "body",
            "",
        );
    }
    if x.malformed_multipart {
        c.add(
            Category::ProtocolViolation,
            Some(Hit::new(60, "PROTO-MULTIPART", "Multipart sai định dạng")),
            "body",
            content_type,
        );
    }

    // Đường dẫn: xét cả dạng thô để thấy `../` trước khi chuẩn hoá.
    for p in decode::variants(req.path) {
        c.add(
            Category::SensitiveFile,
            request::sensitive_path(&p),
            "path",
            &p,
        );
        c.add(Category::PathTraversal, inject::traversal(&p), "path", &p);
        c.add(Category::CrlfInjection, inject::crlf(&p), "path", &p);
        if p.contains(['\r', '\n']) {
            c.add(
                Category::CrlfInjection,
                Some(Hit::new(
                    74,
                    "CRLF-PATH",
                    "Ký tự xuống dòng trong đường dẫn",
                )),
                "path",
                &p,
            );
        }
        if p.contains('\0') {
            c.add(
                Category::ProtocolViolation,
                Some(Hit::new(88, "PROTO-NULL", "Byte rỗng trong đường dẫn")),
                "path",
                &p,
            );
        }
        // Mỗi đoạn đường dẫn có thể là tham số REST.
        for seg in p.split('/').filter(|s| !trivially_safe(s)) {
            c.add(Category::Sqli, sqli::detect(seg), "path", seg);
            c.add(
                Category::CommandInjection,
                inject::command(seg),
                "path",
                seg,
            );
        }
        c.add(Category::Xss, xss::detect(&p), "path", &p);
        c.add(Category::CodeInjection, inject::code(&p), "path", &p);
        c.add(Category::Ssti, inject::ssti(&p), "path", &p);
    }

    for i in &x.inputs {
        scan(&mut c, i);
    }
    for f in &x.files {
        c.add(
            Category::MaliciousUpload,
            request::upload(f),
            &format!("file:{}", f.field),
            &f.filename,
        );
    }
    if let Some(t) = &x.raw_text {
        c.add(Category::Xxe, inject::xxe(t), "body", t);
    }
    if !c.out.is_empty() && !policy.exclusions.is_empty() {
        exclude(&mut c.out, req.path, policy);
    }
    c.out.sort_by_key(|f| std::cmp::Reverse(f.confidence));
    Verdict { findings: c.out }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(method: &str, url: &str, ct: &str, body: &[u8]) -> Verdict {
        let (path, query) = url.split_once('?').unwrap_or((url, ""));
        let headers = vec![
            ("User-Agent".into(), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36".into()),
            ("Content-Type".into(), ct.to_owned()),
        ];
        inspect(
            &Request {
                method,
                path,
                query,
                headers: &headers,
                body,
            },
            &Policy::default(),
        )
    }

    #[test]
    fn end_to_end() {
        let q = run("GET", "/p?id=1%27%20union%20select%201,2--%20", "", b"");
        assert_eq!(q.top().unwrap().category, Category::Sqli);
        assert_eq!(q.top().unwrap().location, "query:id");
        assert!(run(
            "POST",
            "/",
            "application/json",
            br#"{"a":{"b":"\u003cscript\u003ealert(1)"}}"#
        )
        .is_attack());
        assert!(
            run("POST", "/", "text/plain", br#"{"a":"${jndi:ldap://x/a}"}"#).is_attack(),
            "Content-Type giả"
        );
        assert!(run("GET", "/a/..%2f..%2f..%2fetc%2fpasswd", "", b"").is_attack());
        assert!(run("GET", "/.git/config", "", b"").is_attack());
        assert!(!run("GET", "/san-pham/may-chu-ao?trang=2&sap-xep=gia", "", b"").is_attack());
        assert!(!run(
            "POST",
            "/dang-nhap",
            "application/x-www-form-urlencoded",
            "ten=Nguy%E1%BB%85n+V%C4%83n+A&mk=P%40ss%27w0rd%21%26x".as_bytes()
        )
        .is_attack());
    }

    #[test]
    fn padding_does_not_hide_payload() {
        let mut b = b"a=".to_vec();
        b.extend(vec![b'x'; 300_000]);
        b.extend(b"&b=1' or '1'='1");
        assert!(run("POST", "/", "application/x-www-form-urlencoded", &b).is_attack());
        let mut b = b"a=".to_vec();
        b.extend(vec![b'x'; 200_000]);
        b.extend(b"<script>alert(1)</script>");
        assert!(run("POST", "/", "application/x-www-form-urlencoded", &b).is_attack());
    }

    #[test]
    fn disabled_category_is_ignored() {
        let mut p = Policy::default();
        p.sensitivity.insert(Category::Sqli, Sensitivity::Off);
        let r = Request {
            method: "GET",
            path: "/",
            query: "id=1+or+1=1",
            headers: &[],
            body: b"",
        };
        assert!(!inspect(&r, &p).is_attack());
        assert!(inspect(&r, &Policy::default()).is_attack());
    }

    #[test]
    fn path_normalization() {
        assert_eq!(normalize_path("/a/%2e%2e//admin/./x/"), "/admin/x/");
        assert_eq!(normalize_path("/%2561dmin"), "/admin");
        assert_eq!(normalize_path("/../.."), "/");
    }

    #[test]
    fn exclusions_are_narrow() {
        let mut p = Policy {
            exclusions: vec![waf_types::Exclusion {
                path: "/bai-viet/*".into(),
                category: Some(Category::Xss),
                location: Some("query:nd".into()),
                note: String::new(),
            }],
            ..Default::default()
        };
        p.validate().unwrap();
        let hit = |path: &str, query: &str| {
            inspect(
                &Request {
                    method: "GET",
                    path,
                    query,
                    headers: &[],
                    body: b"",
                },
                &p,
            )
            .is_attack()
        };
        let x = "nd=%3Cscript%3Ealert(1)%3C/script%3E";
        assert!(!hit("/bai-viet/sua", x));
        assert!(hit("/b%C3%A0i-viet", x) && !hit("/bai-viet/m%E1%BB%9Bi", x));
        assert!(hit("/khac", x), "đường dẫn khác");
        assert!(hit("/bai-viet/sua", &x.replace("nd", "q")), "tham số khác");
        assert!(
            hit("/bai-viet/sua", "nd=1'%20union%20select%201,2--"),
            "nhóm khác"
        );
        for sneaky in [
            "/bai-viet/../khac",
            "/bai-viet/%2e%2e/khac",
            "/bai-viet/%252e%252e/khac",
        ] {
            assert!(hit(sneaky, x), "{sneaky}");
        }
        p.exclusions[0] = waf_types::Exclusion {
            path: "/*".into(),
            category: None,
            location: None,
            note: String::new(),
        };
        assert!(p.validate().is_err());
    }

    /// Đầu vào bất kỳ không được làm engine panic.
    #[test]
    fn never_panics_on_garbage() {
        let alphabet = b"'\"<>/\\%u&#x;(){}$`|*-=[]@!~^.,:+ \n\r\0aA1\xC3\xA9\xFF";
        let mut seed = 0x9E3779B97F4A7C15u64;
        for _ in 0..3000 {
            let mut v = Vec::new();
            for _ in 0..(seed % 60) + 1 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                v.push(alphabet[(seed % alphabet.len() as u64) as usize]);
            }
            let s = String::from_utf8_lossy(&v).into_owned();
            let h = vec![
                ("Cookie".into(), s.clone()),
                ("X-A".into(), s.clone()),
                (
                    "Content-Type".into(),
                    format!("multipart/form-data; boundary={s}"),
                ),
            ];
            inspect(
                &Request {
                    method: "POST",
                    path: &s,
                    query: &s,
                    headers: &h,
                    body: &v,
                },
                &Policy::default(),
            );
        }
    }
}
