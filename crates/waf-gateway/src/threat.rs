//! Tra cứu IP trong dữ liệu IP xấu bằng tìm kiếm nhị phân trên các dải đã gộp.

use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Default)]
pub struct Threats {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Copy + Ord>(mut v: Vec<(T, T)>) -> Vec<(T, T)> {
    v.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(l) if a <= l.1 => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

fn find<T: Copy + Ord>(v: &[(T, T)], x: T) -> bool {
    let i = v.partition_point(|r| r.0 <= x);
    i > 0 && v[i - 1].1 >= x
}

impl Threats {
    pub fn new(nets: &[IpNet]) -> Self {
        let (mut v4, mut v6) = (vec![], vec![]);
        for n in nets {
            match n {
                IpNet::V4(n) => v4.push((n.network().into(), n.broadcast().into())),
                IpNet::V6(n) => v6.push((n.network().into(), n.broadcast().into())),
            }
        }
        Self {
            v4: merge(v4),
            v6: merge(v6),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(i) => find(&self.v4, i.into()),
            IpAddr::V6(i) => find(&self.v6, i.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let t = Threats::new(
            &["1.10.16.0/20", "1.10.0.0/16", "5.5.5.5/32", "2001:db8::/32"]
                .map(|n| n.parse().unwrap()),
        );
        for (ip, want) in [
            ("1.10.255.255", true),
            ("1.11.0.0", false),
            ("1.9.255.255", false),
            ("5.5.5.5", true),
            ("5.5.5.6", false),
            ("2001:db8::1", true),
            ("2001:db9::1", false),
        ] {
            assert_eq!(t.contains(ip.parse().unwrap()), want, "{ip}");
        }
        assert!(!Threats::default().contains("1.1.1.1".parse().unwrap()));
    }
}
