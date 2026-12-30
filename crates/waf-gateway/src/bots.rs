//! Xác minh bot tìm kiếm bằng DNS ngược rồi DNS xuôi, có bộ nhớ đệm.

use dashmap::DashMap;
use hickory_resolver::{
    config::{NameServerConfigGroup, ResolverConfig},
    name_server::TokioConnectionProvider,
    TokioResolver,
};
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const TTL: Duration = Duration::from_secs(6 * 3600);
/// Lỗi DNS tạm thời được thử lại sớm.
const RETRY: Duration = Duration::from_secs(60);
const MAX: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    Genuine,
    Fake,
    /// DNS không trả lời: không đủ căn cứ để chặn hay miễn kiểm tra.
    Unknown,
}

pub struct Bots {
    dns: Option<TokioResolver>,
    cache: DashMap<(IpAddr, &'static str), (Instant, Identity)>,
}

/// So khớp trọn nhãn: `evilgooglebot.com` không khớp `.googlebot.com`.
fn belongs(host: &str, suffixes: &[&str]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    suffixes.iter().any(|s| h.ends_with(s))
}

impl Bots {
    pub fn new(server: Option<SocketAddr>) -> Self {
        let b = match server {
            Some(a) => Ok(TokioResolver::builder_with_config(
                ResolverConfig::from_parts(
                    None,
                    vec![],
                    NameServerConfigGroup::from_ips_clear(&[a.ip()], a.port(), true),
                ),
                TokioConnectionProvider::default(),
            )),
            None => TokioResolver::builder_tokio(),
        };
        let dns = match b {
            Ok(mut b) => {
                let o = b.options_mut();
                o.timeout = Duration::from_millis(800);
                o.attempts = 1;
                Some(b.build())
            }
            Err(e) => {
                tracing::warn!("không đọc được cấu hình DNS, tắt xác minh bot: {e}");
                None
            }
        };
        Self {
            dns,
            cache: DashMap::new(),
        }
    }

    pub async fn identify(&self, ip: IpAddr, bot: &'static str, suffixes: &[&str]) -> Identity {
        let key = (ip, bot);
        if let Some(e) = self.cache.get(&key).filter(|e| e.0 > Instant::now()) {
            return e.1;
        }
        // Trần tổng thời gian để DNS chậm không giữ request lâu.
        let id = tokio::time::timeout(Duration::from_millis(1500), self.lookup(ip, suffixes))
            .await
            .unwrap_or(Identity::Unknown);
        if self.cache.len() < MAX {
            let ttl = if id == Identity::Unknown { RETRY } else { TTL };
            self.cache.insert(key, (Instant::now() + ttl, id));
        }
        id
    }

    async fn lookup(&self, ip: IpAddr, suffixes: &[&str]) -> Identity {
        let Some(dns) = &self.dns else {
            return Identity::Unknown;
        };
        let names: Vec<String> = match dns.reverse_lookup(ip).await {
            Ok(r) => r.iter().map(|n| n.to_string()).collect(),
            Err(e) if e.is_no_records_found() => return Identity::Fake,
            Err(_) => return Identity::Unknown,
        };
        for n in names.iter().filter(|n| belongs(n, suffixes)).take(3) {
            match dns.lookup_ip(n.as_str()).await {
                Ok(a) if a.iter().any(|x| x == ip) => return Identity::Genuine,
                Ok(_) => {}
                Err(e) if e.is_no_records_found() => {}
                Err(_) => return Identity::Unknown,
            }
        }
        Identity::Fake
    }

    pub fn cleanup(&self) {
        let now = Instant::now();
        self.cache.retain(|_, e| e.0 > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matches_whole_labels() {
        let s = &[".googlebot.com", ".google.com"];
        assert!(belongs("crawl-66-249-66-1.Googlebot.com.", s));
        assert!(!belongs("evilgooglebot.com.", s));
        assert!(!belongs("crawl.googlebot.com.evil.vn.", s));
    }
}
