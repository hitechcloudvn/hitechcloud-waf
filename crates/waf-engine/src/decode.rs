//! Giải mã nhiều tầng để vô hiệu hoá kỹ thuật che giấu payload.

use base64::{
    alphabet,
    engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
    Engine,
};

const MAX_ROUNDS: usize = 8;
const MAX_BASE64_LEN: usize = 64 * 1024;

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

fn hex_n(b: &[u8]) -> Option<u32> {
    b.iter()
        .try_fold(0u32, |a, &c| Some(a << 4 | hex(c)? as u32))
}

fn push_char(out: &mut Vec<u8>, cp: u32) {
    // Ký tự fullwidth thường được máy chủ (IIS, một số ORM) chuyển về ASCII.
    let cp = if (0xFF01..=0xFF5E).contains(&cp) {
        cp - 0xFEE0
    } else {
        cp
    };
    let c = char::from_u32(cp).unwrap_or('\u{FFFD}');
    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// Giải mã phần trăm một lần, hỗ trợ `%uXXXX` và UTF-8 overlong.
pub fn url_decode(input: &[u8], plus_as_space: bool) -> String {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'%' => {
                if let Some(b) = input.get(i + 1..i + 3).and_then(hex_n) {
                    out.push(b as u8);
                    i += 3;
                    continue;
                }
                if matches!(input.get(i + 1), Some(b'u' | b'U')) {
                    if let Some(cp) = input.get(i + 2..i + 6).and_then(hex_n) {
                        push_char(&mut out, cp);
                        i += 6;
                        continue;
                    }
                }
                out.push(b'%');
            }
            b'+' if plus_as_space => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    lossy(out)
}

/// Chuyển byte sang chuỗi, quy đổi overlong 2 byte (C0/C1) về ASCII.
pub fn lossy(mut v: Vec<u8>) -> String {
    if v.iter().any(|b| matches!(b, 0xC0 | 0xC1)) {
        let mut out = Vec::with_capacity(v.len());
        let mut i = 0;
        while i < v.len() {
            if matches!(v[i], 0xC0 | 0xC1) && v.get(i + 1).is_some_and(|b| b & 0xC0 == 0x80) {
                out.push((v[i] & 0x1F) << 6 | (v[i + 1] & 0x3F));
                i += 2;
            } else {
                out.push(v[i]);
                i += 1;
            }
        }
        v = out;
    }
    String::from_utf8(v).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

const ENTITIES: &[(&str, char)] = &[
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("amp", '&'),
    ("colon", ':'),
    ("lpar", '('),
    ("rpar", ')'),
    ("sol", '/'),
    ("bsol", '\\'),
    ("equals", '='),
    ("semi", ';'),
    ("newline", '\n'),
    ("tab", '\t'),
    ("grave", '`'),
    ("dollar", '$'),
    ("lcub", '{'),
    ("rcub", '}'),
];

fn html_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'&' {
            if b.get(i + 1) == Some(&b'#') {
                let hexa = matches!(b.get(i + 2), Some(b'x' | b'X'));
                let start = i + if hexa { 3 } else { 2 };
                let mut j = start;
                let mut cp: u32 = 0;
                while j < b.len() && j - start < 10 {
                    let d = if hexa {
                        hex(b[j])
                    } else {
                        b[j].is_ascii_digit().then(|| b[j] - b'0')
                    };
                    let Some(d) = d else { break };
                    cp = cp
                        .saturating_mul(if hexa { 16 } else { 10 })
                        .saturating_add(d as u32);
                    j += 1;
                }
                if j > start {
                    push_char(&mut out, cp);
                    i = j + usize::from(b.get(j) == Some(&b';'));
                    continue;
                }
            } else if let Some((n, c)) = ENTITIES.iter().find(|(n, _)| {
                b.get(i + 1..i + 1 + n.len())
                    .is_some_and(|x| x.eq_ignore_ascii_case(n.as_bytes()))
                    && b.get(i + 1 + n.len()) == Some(&b';')
            }) {
                out.push(*c as u8);
                i += n.len() + 2;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    lossy(out)
}

/// Giải mã `\xNN`, `\uNNNN`, `\u{N}`.
fn js_unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            match b.get(i + 1) {
                Some(b'x') => {
                    if let Some(cp) = b.get(i + 2..i + 4).and_then(hex_n) {
                        push_char(&mut out, cp);
                        i += 4;
                        continue;
                    }
                }
                Some(b'u') => {
                    if let Some(cp) = b.get(i + 2..i + 6).and_then(hex_n) {
                        push_char(&mut out, cp);
                        i += 6;
                        continue;
                    }
                    if b.get(i + 2) == Some(&b'{') {
                        if let Some(end) = b[i + 3..].iter().take(8).position(|&c| c == b'}') {
                            if let Some(cp) = hex_n(&b[i + 3..i + 3 + end]).filter(|_| end > 0) {
                                push_char(&mut out, cp);
                                i += end + 4;
                                continue;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(b[i]);
        i += 1;
    }
    lossy(out)
}

pub fn base64_text(s: &str) -> Option<String> {
    let t = s.trim();
    let t = match t.find(";base64,") {
        Some(p) if t.starts_with("data:") => &t[p + 8..],
        _ => t,
    };
    if !(12..=MAX_BASE64_LEN).contains(&t.len())
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return None;
    }
    let cfg = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let std = t.replace('-', "+").replace('_', "/");
    let raw = GeneralPurpose::new(&alphabet::STANDARD, cfg)
        .decode(std)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let printable = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    (printable == text.chars().count()).then_some(text)
}

/// Trả về các dạng giải mã khác nhau của `s`, bắt đầu bằng chính nó.
pub fn variants(s: &str) -> Vec<String> {
    let mut out = vec![s.to_owned()];
    let mut cur = s.to_owned();
    for _ in 0..MAX_ROUNDS {
        let mut next = cur.clone();
        if next.contains('%') {
            next = url_decode(next.as_bytes(), false);
        }
        if next.contains('&') {
            next = html_decode(&next);
        }
        if next.contains("\\x") || next.contains("\\u") {
            next = js_unescape(&next);
        }
        if next.chars().any(|c| ('\u{FF01}'..='\u{FF5E}').contains(&c)) {
            let mut v = Vec::with_capacity(next.len());
            next.chars().for_each(|c| push_char(&mut v, c as u32));
            next = lossy(v);
        }
        if next == cur {
            // Chỉ thử base64 khi các tầng khác đã hết; payload có thể được mã hoá chồng.
            match base64_text(&cur) {
                Some(d) => next = d,
                None => break,
            }
        }
        out.push(next.clone());
        cur = next;
    }
    // Base64 nằm trong cặp nháy của dữ liệu tuần tự hoá, ví dụ `s:16:"L2V0Yy9wYXNzd2Q="`.
    if cur.len() <= 16 * 1024 && cur.contains(['"', '\'']) {
        out.extend(
            cur.split(['"', '\''])
                .filter(|t| t.len() >= 12)
                .filter_map(base64_text)
                .take(16),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layered() {
        assert!(variants("%253Cscript%253E").contains(&"<script>".to_string()));
        assert!(variants("&#x3c;svg&gt;").contains(&"<svg>".to_string()));
        assert!(variants(r"\u003cscript\x3e").contains(&"<script>".to_string()));
        assert!(variants("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")
            .last()
            .unwrap()
            .starts_with("<script>"));
        assert_eq!(url_decode(b"%c0%ae%c0%ae/", false), "../");
        assert_eq!(url_decode(b"100%+a%", true), "100% a%");
        assert!(variants("＜script＞").contains(&"<script>".to_string()));
    }
}
