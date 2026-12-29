//! Giới hạn tần suất (cửa sổ trượt xấp xỉ) và danh sách cấm tạm thời, theo từng gateway.

use dashmap::DashMap;
use std::{
    net::{IpAddr, Ipv6Addr},
    time::{Duration, Instant},
};
use uuid::Uuid;

/// Trần số khoá để kẻ tấn công không làm cạn bộ nhớ bằng nhiều IP.
const MAX_KEYS: usize = 1_000_000;

/// Gộp IPv6 theo /64 vì một khách thường sở hữu trọn dải này.
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

struct Window {
    start: Instant,
    len: Duration,
    cur: u32,
    prev: u32,
}

#[derive(Default)]
pub struct Limiter {
    windows: DashMap<(Uuid, IpAddr), Window>,
    bans: DashMap<(Uuid, IpAddr), Instant>,
    quiet: DashMap<(Uuid, IpAddr), Instant>,
}

impl Limiter {
    /// Ghi nhận một lượt và trả về `true` nếu đã vượt `limit` trong `secs` giây.
    pub fn hit(&self, id: Uuid, ip: IpAddr, limit: u32, secs: u32) -> bool {
        self.hit_at(id, ip, limit, secs, Instant::now())
    }

    fn hit_at(&self, id: Uuid, ip: IpAddr, limit: u32, secs: u32, now: Instant) -> bool {
        let key = (id, ip_key(ip));
        let len = Duration::from_secs(secs.max(1) as u64);
        if self.windows.len() >= MAX_KEYS && !self.windows.contains_key(&key) {
            return false;
        }
        let mut w = self.windows.entry(key).or_insert(Window {
            start: now,
            len,
            cur: 0,
            prev: 0,
        });
        let age = now.saturating_duration_since(w.start);
        if age >= len * 2 || w.len != len {
            *w = Window {
                start: now,
                len,
                cur: 0,
                prev: 0,
            };
        } else if age >= len {
            w.prev = w.cur;
            w.cur = 0;
            w.start += len;
        }
        w.cur = w.cur.saturating_add(1);
        let frac = 1.0 - now.saturating_duration_since(w.start).as_secs_f64() / len.as_secs_f64();
        w.prev as f64 * frac.max(0.0) + w.cur as f64 > limit as f64
    }

    pub fn ban(&self, site: Uuid, ip: IpAddr, secs: u32) {
        if self.bans.len() < MAX_KEYS {
            self.bans.insert(
                (site, ip_key(ip)),
                Instant::now() + Duration::from_secs(secs as u64),
            );
        }
    }

    pub fn banned(&self, site: Uuid, ip: IpAddr) -> bool {
        self.bans
            .get(&(site, ip_key(ip)))
            .is_some_and(|t| *t > Instant::now())
    }

    /// `true` tối đa một lần mỗi 10 giây cho mỗi khoá, tránh nhật ký bị ngập bởi IP đã cấm.
    pub fn should_log(&self, id: Uuid, ip: IpAddr) -> bool {
        let now = Instant::now();
        let key = (id, ip_key(ip));
        if self.quiet.get(&key).is_some_and(|t| *t > now) || self.quiet.len() >= MAX_KEYS {
            return false;
        }
        self.quiet.insert(key, now + Duration::from_secs(10));
        true
    }

    pub fn cleanup(&self) {
        let now = Instant::now();
        self.windows
            .retain(|_, w| now.saturating_duration_since(w.start) < w.len * 2);
        self.bans.retain(|_, t| *t > now);
        self.quiet.retain(|_, t| *t > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window() {
        let l = Limiter::default();
        let (id, ip) = (Uuid::new_v4(), "1.2.3.4".parse().unwrap());
        let t = Instant::now();
        assert!((0..5).all(|_| !l.hit_at(id, ip, 5, 10, t)));
        assert!(l.hit_at(id, ip, 5, 10, t));
        // Nửa cửa sổ sau vẫn tính một phần lượt của cửa sổ trước.
        assert!(!l.hit_at(id, ip, 5, 10, t + Duration::from_secs(15)));
        assert!((0..3).any(|_| l.hit_at(id, ip, 5, 10, t + Duration::from_secs(15))));
        assert!(!l.hit_at(id, ip, 5, 10, t + Duration::from_secs(60)));
    }

    #[test]
    fn ipv6_shares_prefix_and_bans() {
        let l = Limiter::default();
        let id = Uuid::new_v4();
        l.ban(id, "2001:db8:1:2::1".parse().unwrap(), 60);
        assert!(l.banned(id, "2001:db8:1:2:ffff::9".parse().unwrap()));
        assert!(!l.banned(id, "2001:db8:1:3::1".parse().unwrap()));
        assert!(!l.banned(Uuid::new_v4(), "2001:db8:1:2::1".parse().unwrap()));
    }
}
