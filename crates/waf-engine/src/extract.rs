//! Tách request thành các giá trị đầu vào mà ứng dụng sẽ đọc.

use crate::decode::{base64_text, lossy, url_decode};
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Path,
    Query,
    Cookie,
    Header,
    Body,
}

#[derive(Debug, Clone)]
pub struct Input {
    pub source: Source,
    /// Ví dụ `query:id`, `body:user.name`.
    pub location: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct UploadedFile {
    pub field: String,
    pub filename: String,
    pub head: String,
}

#[derive(Debug, Default)]
pub struct Extracted {
    pub inputs: Vec<Input>,
    pub files: Vec<UploadedFile>,
    /// Thân XML, dùng cho bộ phát hiện XXE.
    pub raw_text: Option<String>,
    /// Số tham số vượt giới hạn hoặc cấu trúc quá sâu.
    pub overflow: bool,
    pub malformed_multipart: bool,
}

pub const MAX_INPUTS: usize = 4000;
const MAX_JSON_DEPTH: usize = 64;
const FILE_HEAD: usize = 16 * 1024;

impl Extracted {
    pub fn push(&mut self, source: Source, prefix: &str, name: String, value: String) {
        if self.inputs.len() >= MAX_INPUTS {
            self.overflow = true;
            return;
        }
        let shown: String = name.chars().take(80).collect();
        self.inputs.push(Input {
            source,
            location: format!("{prefix}:{shown}"),
            name,
            value,
        });
    }

    pub fn query(&mut self, raw: &str) {
        self.pairs(raw.as_bytes(), Source::Query, "query");
        if self.overflow {
            self.inputs.push(Input {
                source: Source::Query,
                location: "query".into(),
                name: "$raw".into(),
                value: url_decode(raw.as_bytes(), true),
            });
        }
    }

    fn pairs(&mut self, raw: &[u8], source: Source, prefix: &str) {
        for part in raw.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
            if self.overflow {
                break;
            }
            let (k, v) = match part.iter().position(|&b| b == b'=') {
                Some(p) => (&part[..p], &part[p + 1..]),
                None => (part, &b""[..]),
            };
            let (k, v) = (url_decode(k, true), url_decode(v, true));
            self.value(source, prefix, k, v);
        }
    }

    /// Thêm một giá trị; nếu là JSON lồng bên trong thì tách tiếp.
    fn value(&mut self, source: Source, prefix: &str, name: String, value: String) {
        self.nested(source, prefix, name, value, 0);
    }

    fn nested(&mut self, source: Source, prefix: &str, name: String, value: String, depth: u8) {
        if depth < 4 {
            let json = |v: &str| v.trim_start().starts_with(['{', '[', '"']);
            if json(&value) && self.json(source, prefix, &name, value.as_bytes(), depth + 1) {
                return;
            }
            // JSON giấu trong base64: tách ra, đồng thời vẫn giữ giá trị gốc.
            if let Some(d) = base64_text(&value).filter(|d| json(d)) {
                self.json(source, prefix, &name, d.as_bytes(), depth + 1);
            }
        }
        self.push(source, prefix, name, value);
    }

    pub fn cookies(&mut self, raw: &str) {
        for part in raw.split(';') {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            let (k, v) = (k.trim(), v.trim().trim_matches('"'));
            if !k.is_empty() {
                self.value(
                    Source::Cookie,
                    "cookie",
                    k.to_owned(),
                    url_decode(v.as_bytes(), false),
                );
            }
        }
    }

    /// Trả về `false` nếu không phải JSON hợp lệ (không thêm gì).
    fn json(&mut self, source: Source, prefix: &str, root: &str, raw: &[u8], depth: u8) -> bool {
        let mut leaves = Vec::new();
        let mut overflow = false;
        let mut de = serde_json::Deserializer::from_slice(raw);
        let ok = JsonWalk {
            path: root.to_owned(),
            depth: 0,
            out: &mut leaves,
            overflow: &mut overflow,
        }
        .deserialize(&mut de)
        .is_ok()
            && de.end().is_ok();
        if ok {
            self.overflow |= overflow;
            for (k, v) in leaves {
                self.nested(source, prefix, k, v, depth);
            }
        }
        ok
    }

    pub fn body(&mut self, content_type: &str, raw: &[u8]) {
        if raw.is_empty() {
            return;
        }
        self.parse_body(content_type, raw);
        if self.overflow {
            // Quá nhiều tham số để tách riêng: quét cả thân như một khối để không bị né.
            let text = url_decode(raw, true);
            self.inputs.push(Input {
                source: Source::Body,
                location: "body:$raw".into(),
                name: "$raw".into(),
                value: text,
            });
        }
    }

    fn parse_body(&mut self, content_type: &str, raw: &[u8]) {
        let ct = content_type.to_ascii_lowercase();
        if ct.contains("multipart/") {
            if let Some(b) = boundary(content_type) {
                self.multipart(&b, raw);
                return;
            }
            self.malformed_multipart = true;
        }
        let first = raw
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            .unwrap_or(0);
        // Không tin Content-Type: nhiều framework tự đoán định dạng.
        if (ct.contains("json") || matches!(first, b'{' | b'['))
            && self.json(Source::Body, "body", "$", raw, 0)
        {
            return;
        }
        if ct.contains("xml") || first == b'<' {
            let text = lossy(decode_utf16(raw).unwrap_or_else(|| raw.to_vec()));
            self.xml(&text);
            self.raw_text = Some(text);
            return;
        }
        let binary = raw
            .iter()
            .take(1024)
            .filter(|&&b| b == 0 || (b < 32 && !b.is_ascii_whitespace()))
            .count();
        // Với form thì không bỏ qua: PHP và nhiều framework vẫn tách tham số dù có byte lạ.
        if binary * 20 > raw.len().min(1024) && !ct.contains("x-www-form-urlencoded") {
            return;
        }
        let looks_form = ct.contains("x-www-form-urlencoded")
            || (!ct.contains("json")
                && raw.contains(&b'=')
                && !raw.iter().take(256).any(|b| *b == b'\n'));
        if looks_form {
            self.pairs(raw, Source::Body, "body");
            return;
        }
        self.push(Source::Body, "body", "$raw".into(), lossy(raw.to_vec()));
    }

    /// Lấy nội dung văn bản và giá trị thuộc tính trong XML.
    fn xml(&mut self, s: &str) {
        let mut rest = s;
        while let Some(lt) = rest.find('<') {
            let text = rest[..lt].trim();
            if !text.is_empty() {
                self.push(Source::Body, "xml", "text".into(), text.to_owned());
            }
            rest = &rest[lt..];
            if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
                let end = cdata.find("]]>").unwrap_or(cdata.len());
                self.push(Source::Body, "xml", "cdata".into(), cdata[..end].to_owned());
                rest = &cdata[(end + 3).min(cdata.len())..];
                continue;
            }
            let Some(gt) = rest.find('>') else { break };
            let tag = &rest[1..gt];
            if !tag.starts_with(['?', '!', '/']) {
                for q in ['"', '\''] {
                    for v in tag.split(q).skip(1).step_by(2).filter(|v| !v.is_empty()) {
                        self.push(Source::Body, "xml", "attr".into(), v.to_owned());
                    }
                }
            }
            rest = &rest[gt + 1..];
        }
        if !rest.trim().is_empty() {
            self.push(Source::Body, "xml", "text".into(), rest.trim().to_owned());
        }
    }

    fn multipart(&mut self, boundary: &str, raw: &[u8]) {
        let delim = format!("--{boundary}").into_bytes();
        let mut starts = Vec::new();
        let mut i = 0;
        while let Some(p) = find(&raw[i..], &delim) {
            starts.push(i + p);
            i += p + delim.len();
            if starts.len() > MAX_INPUTS {
                self.overflow = true;
                break;
            }
        }
        if starts.is_empty() {
            self.malformed_multipart = true;
            // Vẫn kiểm tra như văn bản để không bị né bằng boundary sai.
            self.push(Source::Body, "body", "$raw".into(), lossy(raw.to_vec()));
            return;
        }
        for (n, &s) in starts.iter().enumerate() {
            let end = starts.get(n + 1).copied().unwrap_or(raw.len());
            let part = &raw[s + delim.len()..end];
            if part.starts_with(b"--") {
                break;
            }
            let part = part
                .strip_prefix(b"\r\n")
                .or_else(|| part.strip_prefix(b"\n"))
                .unwrap_or(part);
            let (head, body) = match find(part, b"\r\n\r\n") {
                Some(p) => (&part[..p], &part[p + 4..]),
                None => match find(part, b"\n\n") {
                    Some(p) => (&part[..p], &part[p + 2..]),
                    None => (part, &b""[..]),
                },
            };
            let body = body
                .strip_suffix(b"\r\n")
                .or_else(|| body.strip_suffix(b"\n"))
                .unwrap_or(body);
            let head = lossy(head.to_vec())
                .replace("\r\n ", " ")
                .replace("\r\n\t", " ");
            let disp = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-disposition"))
                .unwrap_or_default();
            let name = attr(disp, "name").unwrap_or_default();
            let filename = attr(disp, "filename").or_else(|| attr(disp, "filename*"));
            match filename {
                Some(f) if !f.is_empty() => {
                    let head = lossy(body[..body.len().min(FILE_HEAD)].to_vec());
                    self.push(Source::Body, "filename", name.clone(), f.clone());
                    self.files.push(UploadedFile {
                        field: name,
                        filename: f,
                        head,
                    });
                }
                _ => self.value(Source::Body, "body", name, lossy(body.to_vec())),
            }
        }
    }
}

fn decode_utf16(raw: &[u8]) -> Option<Vec<u8>> {
    let le = match raw {
        [0xFF, 0xFE, ..] | [b'<', 0, ..] => true,
        [0xFE, 0xFF, ..] | [0, b'<', ..] => false,
        _ => return None,
    };
    let u: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    Some(
        String::from_utf16_lossy(&u)
            .trim_start_matches('\u{FEFF}')
            .as_bytes()
            .to_vec(),
    )
}

pub fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    // Tìm theo byte đầu để tránh so sánh mọi vị trí.
    let first = *n.first()?;
    let mut i = 0;
    while i + n.len() <= h.len() {
        let p = h[i..=h.len() - n.len()].iter().position(|&b| b == first)?;
        i += p;
        if &h[i..i + n.len()] == n {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn attr(line: &str, key: &str) -> Option<String> {
    let mut rest = line;
    while let Some(p) = rest.find(';') {
        rest = rest[p + 1..].trim_start();
        let Some(eq) = rest.find('=') else { break };
        let k = rest[..eq].trim();
        let v = rest[eq + 1..].trim_start();
        let (val, after) = if let Some(q) = v.strip_prefix('"') {
            let mut end = q.len();
            let mut esc = false;
            for (i, c) in q.char_indices() {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    end = i;
                    break;
                }
            }
            (&q[..end], &q[end..])
        } else {
            let end = v.find(';').unwrap_or(v.len());
            (v[..end].trim_end(), &v[end..])
        };
        if k.eq_ignore_ascii_case(key) {
            return Some(val.to_owned());
        }
        rest = after;
    }
    None
}

fn boundary(ct: &str) -> Option<String> {
    attr(ct, "boundary").filter(|b| !b.is_empty() && b.len() <= 200)
}

/// Duyệt JSON, giữ cả các khoá trùng lặp (serde_json::Value chỉ giữ khoá cuối).
struct JsonWalk<'a> {
    path: String,
    depth: usize,
    out: &'a mut Vec<(String, String)>,
    overflow: &'a mut bool,
}

impl JsonWalk<'_> {
    fn leaf(self, v: String) {
        if self.out.len() < MAX_INPUTS {
            self.out.push((self.path, v));
        } else {
            *self.overflow = true;
        }
    }
}

impl<'de> DeserializeSeed<'de> for JsonWalk<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonWalk<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("json")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        self.leaf(v.to_owned());
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        *self.overflow |= self.depth >= MAX_JSON_DEPTH;
        while a
            .next_element_seed(JsonWalk {
                path: self.path.clone(),
                depth: self.depth + 1,
                out: self.out,
                overflow: self.overflow,
            })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        *self.overflow |= self.depth >= MAX_JSON_DEPTH;
        while let Some(k) = a.next_key::<String>()? {
            let path = if self.path == "$" {
                k.clone()
            } else {
                format!("{}.{}", self.path, k)
            };
            // Khoá lạ cũng là đầu vào do khách kiểm soát.
            if !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                if self.out.len() < MAX_INPUTS {
                    self.out.push((path.clone(), String::new()));
                } else {
                    *self.overflow = true;
                }
            }
            a.next_value_seed(JsonWalk {
                path,
                depth: self.depth + 1,
                out: self.out,
                overflow: self.overflow,
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_duplicate_keys_kept() {
        let mut e = Extracted::default();
        e.body(
            "application/json",
            br#"{"id":"evil","id":"ok","a":[{"b":"x"}],"$ne":1}"#,
        );
        let v: Vec<_> = e
            .inputs
            .iter()
            .map(|i| (i.name.as_str(), i.value.as_str()))
            .collect();
        assert_eq!(v, [("id", "evil"), ("id", "ok"), ("a.b", "x"), ("$ne", "")]);
    }

    #[test]
    fn multipart_parts() {
        let body = b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhello\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\nContent-Type: image/png\r\n\r\n<?php x\r\n--B--\r\n";
        let mut e = Extracted::default();
        e.body("multipart/form-data; boundary=B", body);
        assert_eq!(e.inputs[0].value, "hello");
        assert_eq!(e.files[0].filename, "a.php");
        assert_eq!(e.files[0].head, "<?php x");
    }

    #[test]
    fn nested_json_in_query() {
        let mut e = Extracted::default();
        e.query("ctx=%7B%22a%22%3A%22b%22%7D&x=1+2");
        assert_eq!(e.inputs[0].name, "ctx.a");
        assert_eq!(e.inputs[1].value, "1 2");
    }
}
