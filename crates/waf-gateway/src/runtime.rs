//! Cấu hình đã biên dịch, thay thế nguyên khối bằng ArcSwap nên đọc không cần khoá.

use crate::{
    bots::Bots, geo::Geo, limiter::Limiter, telemetry::Telemetry, threat::Threats, tls::Cert,
    upstream::Resolver,
};
use arc_swap::ArcSwap;
use chrono::Utc;
use std::{collections::HashMap, net::IpAddr, sync::Arc};
use waf_engine::rules::CompiledRule;
use waf_types::{IpListKind, SiteConfig, Snapshot};

pub struct Site {
    pub cfg: SiteConfig,
    /// Sắp theo priority tăng dần.
    pub rules: Vec<CompiledRule>,
}

impl Site {
    fn new(mut cfg: SiteConfig) -> Self {
        let mut rules: Vec<_> = std::mem::take(&mut cfg.rules)
            .into_iter()
            .filter_map(|r| {
                let (id, site) = (r.id, cfg.id);
                CompiledRule::compile(r)
                    .map_err(|e| tracing::warn!(rule = %id, %site, "bỏ qua quy tắc lỗi: {e}"))
                    .ok()
            })
            .collect();
        rules.sort_by_key(|r| r.rule.priority);
        Self { cfg, rules }
    }

    /// Mục khớp đầu tiên quyết định. Control plane đã xếp nền tảng → đại lý → khách hàng,
    /// trong mỗi cấp thì cho phép đứng trước chặn.
    pub fn ip_list(&self, ip: IpAddr) -> Option<IpListKind> {
        let now = Utc::now();
        self.cfg
            .ip_entries
            .iter()
            .find(|e| e.net.contains(&ip) && e.expires_at.is_none_or(|t| t > now))
            .map(|e| e.kind)
    }
}

#[derive(Default)]
pub struct Runtime {
    pub version: i64,
    pub challenge_secret: String,
    exact: HashMap<String, Arc<Site>>,
    wildcard: HashMap<String, Arc<Site>>,
    certs: HashMap<String, Arc<Cert>>,
    pub acme: HashMap<String, String>,
    pub threats: Threats,
}

/// `a.b.vn` khớp `*.b.vn` (một cấp, đúng như chứng chỉ wildcard).
fn parent(host: &str) -> Option<&str> {
    host.split_once('.').map(|(_, p)| p)
}

impl Runtime {
    pub fn build(s: Snapshot) -> Self {
        let mut rt = Runtime {
            version: s.version,
            challenge_secret: s.challenge_secret,
            threats: Threats::new(&s.threat_nets),
            ..Default::default()
        };
        for cfg in s.sites {
            let site = Arc::new(Site::new(cfg));
            for d in &site.cfg.domains {
                match d.strip_prefix("*.") {
                    Some(p) => rt.wildcard.insert(p.to_owned(), site.clone()),
                    None => rt.exact.insert(d.clone(), site.clone()),
                };
            }
        }
        for c in s.certs {
            match Cert::parse(&c.cert_pem, &c.key_pem) {
                Ok(cert) => {
                    let cert = Arc::new(cert);
                    c.domains.iter().for_each(|d| {
                        rt.certs.insert(d.to_ascii_lowercase(), cert.clone());
                    });
                }
                Err(e) => tracing::warn!(domains = ?c.domains, "bỏ qua chứng chỉ lỗi: {e}"),
            }
        }
        rt.acme = s
            .acme
            .into_iter()
            .map(|a| (a.token, a.key_authorization))
            .collect();
        rt
    }

    pub fn site(&self, host: &str) -> Option<Arc<Site>> {
        self.exact
            .get(host)
            .or_else(|| self.wildcard.get(parent(host)?))
            .cloned()
    }

    pub fn cert(&self, host: &str) -> Option<Arc<Cert>> {
        self.certs
            .get(host)
            .or_else(|| self.certs.get(&format!("*.{}", parent(host)?)))
            .cloned()
    }
}

pub struct State {
    pub runtime: ArcSwap<Runtime>,
    pub limiter: Limiter,
    pub geo: Geo,
    pub telemetry: Arc<Telemetry>,
    pub resolver: Resolver,
    pub bots: Bots,
}

impl State {
    pub fn new(geo: Geo, telemetry: Arc<Telemetry>, bots: Bots) -> Self {
        Self {
            runtime: Default::default(),
            limiter: Default::default(),
            geo,
            telemetry,
            resolver: Default::default(),
            bots,
        }
    }
}
