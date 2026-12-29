//! Thử thách proof-of-work không trạng thái: trình duyệt tìm nonce, gateway ký cookie thông hành.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use uuid::Uuid;

pub const COOKIE: &str = "hwaf_clearance";
pub const VERIFY_PATH: &str = "/.hwaf/verify";
/// Số bit 0 đầu tiên cần có; khoảng 65 nghìn phép băm, dưới 1 giây trên điện thoại.
const DIFFICULTY: u32 = 16;
const SOLVE_WINDOW: i64 = 300;
const CLEARANCE_TTL: i64 = 3600;

pub struct Client<'a> {
    pub secret: &'a str,
    pub site: Uuid,
    pub ip: IpAddr,
    pub ua: &'a str,
}

impl Client<'_> {
    fn mac(&self, kind: &str, ts: i64) -> String {
        let mut m = Hmac::<Sha256>::new_from_slice(self.secret.as_bytes())
            .expect("HMAC nhận mọi độ dài khoá");
        for part in [
            kind,
            &self.site.to_string(),
            &self.ip.to_string(),
            &ts.to_string(),
            self.ua,
        ] {
            m.update(&(part.len() as u64).to_be_bytes());
            m.update(part.as_bytes());
        }
        URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
    }

    fn same(a: &str, b: &str) -> bool {
        subtle::ConstantTimeEq::ct_eq(a.as_bytes(), b.as_bytes()).into()
    }

    /// Đề bài gửi cho trình duyệt.
    pub fn issue(&self, now: i64) -> String {
        format!("{now}.{}", self.mac("puzzle", now))
    }

    pub fn verify(&self, puzzle: &str, nonce: &str, now: i64) -> bool {
        let Some((ts, mac)) = puzzle.split_once('.') else {
            return false;
        };
        let Ok(ts) = ts.parse::<i64>() else {
            return false;
        };
        if !(0..=SOLVE_WINDOW).contains(&(now - ts))
            || nonce.len() > 20
            || !Self::same(mac, &self.mac("puzzle", ts))
        {
            return false;
        }
        let h = Sha256::digest(format!("{puzzle}:{nonce}"));
        u32::from_be_bytes([h[0], h[1], h[2], h[3]]).leading_zeros() >= DIFFICULTY
    }

    pub fn cookie(&self, now: i64, secure: bool) -> String {
        let exp = now + CLEARANCE_TTL;
        format!(
            "{COOKIE}={exp}.{}; Path=/; Max-Age={CLEARANCE_TTL}; HttpOnly; SameSite=Lax{}",
            self.mac("clearance", exp),
            if secure { "; Secure" } else { "" }
        )
    }

    pub fn cleared(&self, cookie: &str, now: i64) -> bool {
        cookie
            .split(';')
            .filter_map(|p| p.trim().strip_prefix(COOKIE)?.strip_prefix('='))
            .any(|v| {
                let Some((exp, mac)) = v.split_once('.') else {
                    return false;
                };
                exp.parse::<i64>()
                    .is_ok_and(|e| e > now && Self::same(mac, &self.mac("clearance", e)))
            })
    }
}

/// Chỉ chấp nhận đường dẫn cùng gốc để tránh open redirect.
pub fn safe_redirect(to: &str) -> &str {
    let ok = to.starts_with('/')
        && !to.starts_with("//")
        && !to.starts_with(VERIFY_PATH)
        && !to.contains('\\')
        && !to.chars().any(|c| c.is_control());
    if ok {
        to
    } else {
        "/"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_and_clear() {
        let c = Client {
            secret: "s",
            site: Uuid::nil(),
            ip: "1.1.1.1".parse().unwrap(),
            ua: "x",
        };
        let p = c.issue(1000);
        let nonce = (0u64..)
            .map(|n| n.to_string())
            .find(|n| c.verify(&p, n, 1001))
            .unwrap();
        assert!(!c.verify(&p, &nonce, 1000 + SOLVE_WINDOW + 1), "hết hạn");
        let other = Client {
            ip: "2.2.2.2".parse().unwrap(),
            ..c
        };
        assert!(!other.verify(&p, &nonce, 1001), "gắn với IP");
        let ck = c.cookie(1000, true);
        let v = ck.split(';').next().unwrap();
        assert!(
            c.cleared(v, 1001) && !other.cleared(v, 1001) && !c.cleared(v, 1000 + CLEARANCE_TTL)
        );
        assert!(!c.cleared("hwaf_clearance=99999999999.AAAA", 1));
    }

    #[test]
    fn redirects_stay_local() {
        assert_eq!(safe_redirect("/a?b=1"), "/a?b=1");
        for bad in [
            "//evil.com",
            "https://evil.com",
            "/\\evil.com",
            "/a\r\nX: 1",
            "",
        ] {
            assert_eq!(safe_redirect(bad), "/");
        }
    }
}
