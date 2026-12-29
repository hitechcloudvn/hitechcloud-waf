//! Phân giải và chọn máy chủ gốc, chặn địa chỉ nội bộ ngay tại thời điểm kết nối.

use dashmap::DashMap;
use std::{
    hash::{Hash, Hasher},
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use uuid::Uuid;
use waf_types::{net::is_public_ip, LbAlgorithm, SiteConfig, Upstream};

const DNS_TTL: Duration = Duration::from_secs(30);
const DOWN_FOR: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Resolver {
    dns: DashMap<(String, u16), (Instant, Vec<SocketAddr>)>,
    down: DashMap<(Uuid, usize), Instant>,
    rr: AtomicUsize,
}

impl Resolver {
    /// Chọn upstream còn sống, bỏ qua các chỉ số đã thử trong request này.
    pub fn pick(&self, site: &SiteConfig, ip: IpAddr, tried: &[usize]) -> Option<usize> {
        let n = site.upstreams.len();
        if n == 0 {
            return None;
        }
        let start = match site.lb {
            LbAlgorithm::RoundRobin => self.rr.fetch_add(1, Ordering::Relaxed),
            LbAlgorithm::IpHash => {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                ip.hash(&mut h);
                h.finish() as usize
            }
        } % n;
        let order = (0..n)
            .map(|i| (start + i) % n)
            .filter(|i| !tried.contains(i));
        let alive = |i: &usize| {
            self.down
                .get(&(site.id, *i))
                .is_none_or(|t| *t < Instant::now())
        };
        order.clone().find(alive).or_else(|| order.clone().next())
    }

    pub fn mark_down(&self, site: Uuid, idx: usize) {
        self.down.insert((site, idx), Instant::now() + DOWN_FOR);
    }

    pub async fn resolve(&self, u: &Upstream, allow_private: bool) -> Result<SocketAddr, String> {
        let key = (u.host.clone(), u.port);
        let cached = self
            .dns
            .get(&key)
            .filter(|e| e.0.elapsed() < DNS_TTL)
            .map(|e| e.1.clone());
        let addrs = match cached {
            Some(a) => a,
            None => {
                let look = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::net::lookup_host((u.host.as_str(), u.port)),
                )
                .await;
                match look {
                    Ok(Ok(a)) => {
                        let a: Vec<_> = a.collect();
                        self.dns.insert(key, (Instant::now(), a.clone()));
                        a
                    }
                    // DNS lỗi tạm thời: dùng lại kết quả cũ nếu có.
                    _ => self
                        .dns
                        .get(&key)
                        .map(|e| e.1.clone())
                        .ok_or_else(|| format!("không phân giải được {}", u.host))?,
                }
            }
        };
        let ok: Vec<_> = addrs
            .into_iter()
            .filter(|a| allow_private || is_public_ip(a.ip()))
            .collect();
        ok.iter()
            .find(|a| a.is_ipv4())
            .or(ok.first())
            .copied()
            .ok_or_else(|| format!("{} trỏ về địa chỉ nội bộ, không được phép", u.host))
    }

    pub fn cleanup(&self) {
        self.dns
            .retain(|_, e| e.0.elapsed() < Duration::from_secs(3600));
        self.down.retain(|_, t| *t > Instant::now());
    }
}
