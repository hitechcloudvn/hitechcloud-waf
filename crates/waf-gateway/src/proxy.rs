//! Vòng đời một request: định danh khách → danh sách IP → giới hạn → quy tắc → engine → proxy.

use crate::{
    bots::Identity,
    challenge::{self, Client, COOKIE, VERIFY_PATH},
    pages,
    runtime::{Site, State},
    telemetry::Sample,
};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use http::{header, Method, Uri, Version};
use pingora::{
    http::{RequestHeader, ResponseHeader},
    prelude::HttpPeer,
    protocols::ALPN,
    proxy::{FailToProxy, ProxyHttp, Session},
    Error, ErrorType, Result,
};
use std::{
    io::Read,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;
use waf_engine::{
    decode::url_decode,
    detect::request::{self, looks_automated},
    normalize_path,
    rules::RuleCtx,
    Finding,
};
use waf_types::{
    net::canonical, BotAction, Event, EventAction, GeoMode, IpListKind, LimitAction, Mode,
    RuleAction,
};

/// Body lớn hơn mức này được phân tích ở thread pool riêng để không chặn event loop.
const OFFLOAD_BYTES: usize = 128 * 1024;
const DEFAULT_BODY_LIMIT: usize = 10 * 1024 * 1024;

pub struct Waf {
    state: Arc<State>,
}

impl Waf {
    pub fn new(state: Arc<State>) -> Self {
        Self { state }
    }
}

/// Phản hồi do gateway tự sinh.
enum Reply {
    Block,
    TooMany,
    Challenge,
    Maintenance,
    Status(u16),
    Redirect {
        to: String,
        cookie: Option<String>,
        code: u16,
    },
    Text(String),
}

pub struct Ctx {
    start: Instant,
    id: Uuid,
    site: Option<Arc<Site>>,
    ip: IpAddr,
    peer: IpAddr,
    country: Option<String>,
    host: String,
    tls: bool,
    /// Khách thuộc danh sách cho phép hoặc khớp quy tắc allow.
    trusted: bool,
    early: Option<Reply>,
    blocked: bool,
    challenged: bool,
    tried: Vec<usize>,
    current: Option<usize>,
    method: String,
    uri: String,
    ua: String,
}

struct Reason<'a> {
    category: &'a str,
    rule_id: &'a str,
    confidence: u8,
    location: &'a str,
    evidence: &'a str,
}

impl<'a> Reason<'a> {
    fn simple(category: &'a str, rule_id: &'a str, evidence: &'a str) -> Self {
        Self {
            category,
            rule_id,
            confidence: 100,
            location: "",
            evidence,
        }
    }
}

fn hdr<'a>(r: &'a RequestHeader, n: &str) -> &'a str {
    r.headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("")
}

fn clip(s: &str, n: usize) -> String {
    s.chars().filter(|c| *c != '\0').take(n).collect()
}

/// Host dùng để định tuyến. `None` nếu thiếu hoặc mâu thuẫn.
fn request_host(r: &RequestHeader) -> Option<String> {
    let mut hosts = r.headers.get_all(header::HOST).iter();
    let from_header = hosts.next().and_then(|h| h.to_str().ok());
    if hosts.next().is_some() {
        return None;
    }
    // RFC 9112: URI dạng tuyệt đối (và :authority của HTTP/2) được ưu tiên.
    let h = r.uri.host().or(from_header)?;
    let h = if r.uri.host().is_some() || h.starts_with('[') {
        h
    } else {
        h.split(':').next()?
    };
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty() && h.len() <= 253).then_some(h)
}

/// IP thật: chỉ đọc header khi kết nối đến từ proxy tin cậy, duyệt từ phải sang trái.
fn real_ip(r: &RequestHeader, site: &Site, peer: IpAddr) -> IpAddr {
    let p = &site.cfg.policy.real_ip;
    let trusted = |ip: IpAddr| p.trusted_proxies.iter().any(|n| n.contains(&ip));
    let Some(h) = p.header.as_deref().filter(|_| trusted(peer)) else {
        return peer;
    };
    let chain: Vec<&str> = r
        .headers
        .get_all(h)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    let mut last = peer;
    for x in chain.iter().rev() {
        let Ok(ip) = x.trim().parse::<IpAddr>().map(canonical) else {
            return last;
        };
        last = ip;
        if !trusted(ip) {
            return ip;
        }
    }
    last
}

/// Giải nén body để kiểm tra. `Err` nếu dùng kiểu nén không đọc được hoặc vượt giới hạn.
fn inflate(encoding: &str, body: &[u8], limit: usize) -> std::result::Result<Vec<u8>, ()> {
    let mut cur = body.to_vec();
    for e in encoding
        .split(',')
        .rev()
        .map(|e| e.trim().to_ascii_lowercase())
    {
        let mut out = Vec::new();
        let cap = limit as u64 + 1;
        let ok = match e.as_str() {
            "" | "identity" => continue,
            "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(&cur[..])
                .take(cap)
                .read_to_end(&mut out)
                .is_ok(),
            "deflate" => {
                flate2::read::ZlibDecoder::new(&cur[..])
                    .take(cap)
                    .read_to_end(&mut out)
                    .is_ok()
                    || {
                        out.clear();
                        flate2::read::DeflateDecoder::new(&cur[..])
                            .take(cap)
                            .read_to_end(&mut out)
                            .is_ok()
                    }
            }
            _ => false,
        };
        if !ok || out.len() > limit {
            return Err(());
        }
        cur = out;
    }
    Ok(cur)
}

impl Waf {
    fn log(&self, ctx: &Ctx, action: EventAction, r: Reason) {
        let Some(site) = &ctx.site else { return };
        self.state.telemetry.event(Event {
            id: ctx.id,
            site_id: site.cfg.id,
            ts: Utc::now(),
            client_ip: ctx.ip,
            country: ctx.country.clone(),
            method: clip(&ctx.method, 16),
            host: ctx.host.clone(),
            uri: clip(&ctx.uri, 2000),
            user_agent: clip(&ctx.ua, 500),
            action,
            category: r.category.into(),
            rule_id: r.rule_id.into(),
            confidence: r.confidence,
            location: clip(r.location, 200),
            evidence: clip(r.evidence, 500),
        });
    }

    /// Ghi sự kiện và trả về phản hồi cần thực thi; chế độ giám sát không bao giờ can thiệp.
    fn enforce(
        &self,
        ctx: &mut Ctx,
        reply: Reply,
        action: EventAction,
        r: Reason,
        quiet: Option<Uuid>,
    ) -> Option<Reply> {
        let monitor = ctx
            .site
            .as_ref()
            .is_some_and(|s| s.cfg.policy.mode == Mode::Monitor);
        if quiet.is_none_or(|id| self.state.limiter.should_log(id, ctx.ip)) {
            self.log(ctx, if monitor { EventAction::Logged } else { action }, r);
        }
        if monitor {
            return None;
        }
        match reply {
            Reply::Challenge => ctx.challenged = true,
            _ => ctx.blocked = true,
        }
        Some(reply)
    }

    fn client<'a>(&self, secret: &'a str, ctx: &'a Ctx, site: &Site) -> Client<'a> {
        Client {
            secret,
            site: site.cfg.id,
            ip: ctx.ip,
            ua: &ctx.ua,
        }
    }

    fn cleared(&self, req: &RequestHeader, ctx: &Ctx, site: &Site) -> bool {
        let rt = self.state.runtime.load();
        let now = Utc::now().timestamp();
        req.headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|c| c.to_str().ok())
            .any(|c| self.client(&rt.challenge_secret, ctx, site).cleared(c, now))
    }

    /// Các bước chỉ cần header, chạy trước khi nhận body.
    fn preflight(&self, req: &RequestHeader, ctx: &mut Ctx) -> Option<Reply> {
        let path = req.uri.path();
        if path == "/.hwaf/health" {
            return Some(Reply::Text("ok".into()));
        }
        let rt = self.state.runtime.load();
        if let Some(t) = path.strip_prefix("/.well-known/acme-challenge/") {
            if let Some(k) = rt.acme.get(t) {
                return Some(Reply::Text(k.clone()));
            }
        }
        let Some(host) = request_host(req) else {
            return Some(Reply::Status(400));
        };
        ctx.host = host;
        let Some(site) = rt.site(&ctx.host) else {
            return Some(Reply::Status(404));
        };
        ctx.site = Some(site.clone());
        let p = &site.cfg.policy;
        ctx.ip = real_ip(req, &site, ctx.peer);
        ctx.country = self.state.geo.country(ctx.ip);
        // Sau proxy tin cậy, giao thức gốc nằm trong X-Forwarded-Proto.
        if ctx.ip != ctx.peer && hdr(req, "x-forwarded-proto").eq_ignore_ascii_case("https") {
            ctx.tls = true;
        }
        if site.cfg.suspended {
            return Some(Reply::Status(503));
        }
        // Upgrade kèm body sẽ khiến phần sau không được kiểm tra.
        if req.headers.contains_key(header::UPGRADE)
            && (req.method != Method::GET
                || req.headers.contains_key(header::TRANSFER_ENCODING)
                || !matches!(hdr(req, "content-length"), "" | "0"))
        {
            return Some(Reply::Status(400));
        }
        if p.force_https && !ctx.tls {
            let pq = req.uri.path_and_query().map_or("/", |x| x.as_str());
            return Some(Reply::Redirect {
                to: format!("https://{}{pq}", ctx.host),
                cookie: None,
                code: 308,
            });
        }
        let listed = site.ip_list(ctx.ip);
        if p.maintenance.enabled && listed != Some(IpListKind::Allow) {
            return Some(Reply::Maintenance);
        }
        if p.mode == Mode::Off {
            ctx.trusted = true;
            return None;
        }
        match listed {
            Some(IpListKind::Allow) => {
                ctx.trusted = true;
                return None;
            }
            Some(IpListKind::Deny) => {
                if let Some(r) = self.enforce(
                    ctx,
                    Reply::Block,
                    EventAction::Blocked,
                    Reason::simple("ip_deny", "IP-DENY", ""),
                    Some(site.cfg.id),
                ) {
                    return Some(r);
                }
            }
            None => {}
        }
        if self.state.limiter.banned(site.cfg.id, ctx.ip) {
            if let Some(r) = self.enforce(
                ctx,
                Reply::Block,
                EventAction::Banned,
                Reason::simple("ban", "IP-BANNED", ""),
                Some(site.cfg.id),
            ) {
                return Some(r);
            }
        }
        if p.threat_intel && rt.threats.contains(ctx.ip) {
            if let Some(r) = self.enforce(
                ctx,
                Reply::Block,
                EventAction::Blocked,
                Reason::simple("threat_intel", "IP-THREAT", ""),
                Some(site.cfg.id),
            ) {
                return Some(r);
            }
        }
        if p.geo.mode != GeoMode::Off {
            if let Some(c) = ctx.country.clone() {
                if p.geo.countries.contains(&c) != (p.geo.mode == GeoMode::Allow) {
                    if let Some(r) = self.enforce(
                        ctx,
                        Reply::Block,
                        EventAction::Blocked,
                        Reason::simple("geo", "GEO-DENY", &c),
                        Some(site.cfg.id),
                    ) {
                        return Some(r);
                    }
                }
            }
        }
        if path == VERIFY_PATH {
            return Some(self.verify(req, ctx, &site));
        }
        let norm = normalize_path(path);
        for l in &site.cfg.rate_limits {
            if !norm.starts_with(&l.path_prefix)
                || !(l.methods.is_empty() || l.methods.iter().any(|m| m == req.method.as_str()))
            {
                continue;
            }
            if !self
                .state
                .limiter
                .hit(l.id, ctx.ip, l.requests, l.window_secs)
            {
                continue;
            }
            let id = l.id.to_string();
            let why = Reason::simple("rate_limit", &id, &l.name);
            let r = match l.action {
                LimitAction::Block => self.enforce(
                    ctx,
                    Reply::TooMany,
                    EventAction::RateLimited,
                    why,
                    Some(l.id),
                ),
                LimitAction::Challenge if self.cleared(req, ctx, &site) => None,
                LimitAction::Challenge => self.enforce(
                    ctx,
                    Reply::Challenge,
                    EventAction::Challenged,
                    why,
                    Some(l.id),
                ),
                LimitAction::Ban => {
                    if p.mode == Mode::Block {
                        self.state.limiter.ban(site.cfg.id, ctx.ip, l.ban_secs);
                    }
                    self.enforce(ctx, Reply::Block, EventAction::Banned, why, Some(l.id))
                }
            };
            if r.is_some() {
                return r;
            }
        }
        None
    }

    fn verify(&self, req: &RequestHeader, ctx: &Ctx, site: &Site) -> Reply {
        let get = |k: &str| {
            req.uri
                .query()
                .unwrap_or("")
                .split('&')
                .filter_map(|p| p.split_once('='))
                .find(|(n, _)| *n == k)
                .map(|(_, v)| url_decode(v.as_bytes(), true))
                .unwrap_or_default()
        };
        let rt = self.state.runtime.load();
        let c = self.client(&rt.challenge_secret, ctx, site);
        let now = Utc::now().timestamp();
        let cookie = c
            .verify(&get("p"), &get("n"), now)
            .then(|| c.cookie(now, ctx.tls));
        Reply::Redirect {
            to: challenge::safe_redirect(&get("r")).to_owned(),
            cookie,
            code: 302,
        }
    }

    /// Chính sách bot. `Ok(true)` nếu là bot tìm kiếm đã xác minh.
    async fn bots(&self, ctx: &mut Ctx, site: &Site) -> std::result::Result<bool, Reply> {
        let b = &site.cfg.policy.bots;
        let ua = ctx.ua.clone();
        if b.verify_search_bots {
            if let Some((name, suffixes)) = request::search_bot(&ua) {
                match self.state.bots.identify(ctx.ip, name, suffixes).await {
                    Identity::Genuine => return Ok(true),
                    Identity::Unknown => {}
                    Identity::Fake => {
                        let why = Reason::simple("bot", "BOT-FAKE-SEARCH", name);
                        let id = Some(site.cfg.id);
                        if let Some(r) =
                            self.enforce(ctx, Reply::Block, EventAction::Blocked, why, id)
                        {
                            return Err(r);
                        }
                    }
                }
            }
        }
        for (action, id, hit) in [
            (
                b.ai_crawlers,
                "BOT-AI-CRAWLER",
                request::ai_crawler as fn(&str) -> _,
            ),
            (b.scrapers, "BOT-SCRAPER", request::scraper),
        ] {
            if action == BotAction::Allow {
                continue;
            }
            let Some(name) = hit(&ua) else { continue };
            let why = Reason::simple("bot", id, &name);
            if action == BotAction::Block {
                if let Some(r) = self.enforce(
                    ctx,
                    Reply::Block,
                    EventAction::Blocked,
                    why,
                    Some(site.cfg.id),
                ) {
                    return Err(r);
                }
            } else if self.state.limiter.should_log(site.cfg.id, ctx.ip) {
                self.log(ctx, EventAction::Logged, why);
            }
        }
        Ok(false)
    }

    /// Quy tắc tuỳ chỉnh, thử thách và engine, chạy khi đã có trọn body.
    async fn inspect(&self, session: &Session, ctx: &mut Ctx) -> Option<Reply> {
        let site = ctx.site.clone()?;
        let p = &site.cfg.policy;
        let req = session.req_header();
        let headers: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    waf_engine::decode::lossy(v.as_bytes().to_vec()),
                )
            })
            .collect();
        let raw = session.get_buffered_body().cloned().unwrap_or_default();
        let encoding = hdr(req, "content-encoding").to_owned();
        let (body, opaque) = if encoding.is_empty() || raw.is_empty() {
            (raw, false)
        } else {
            match inflate(&encoding, &raw, p.max_body_bytes as usize) {
                Ok(b) => (Bytes::from(b), false),
                Err(()) => (raw, true),
            }
        };
        let path = req.uri.path().to_owned();
        let query = req.uri.query().unwrap_or("").to_owned();

        if !site.rules.is_empty() {
            let norm = normalize_path(&path);
            let dq = url_decode(query.as_bytes(), true);
            let country = ctx.country.clone();
            let host = ctx.host.clone();
            let rc = RuleCtx {
                ip: ctx.ip,
                country: country.as_deref(),
                method: req.method.as_str(),
                host: &host,
                path: &norm,
                query: &dq,
                headers: &headers,
                body: &body,
            };
            for r in site.rules.iter().filter(|r| r.matches(&rc)) {
                let id = r.rule.id.to_string();
                let why = Reason::simple("custom_rule", &id, &r.rule.name);
                let out = match r.action() {
                    RuleAction::Allow => {
                        ctx.trusted = true;
                        return None;
                    }
                    RuleAction::Log => {
                        self.log(ctx, EventAction::Logged, why);
                        None
                    }
                    RuleAction::Block => {
                        self.enforce(ctx, Reply::Block, EventAction::Blocked, why, None)
                    }
                    RuleAction::Challenge if self.cleared(req, ctx, &site) => None,
                    RuleAction::Challenge => self.enforce(
                        ctx,
                        Reply::Challenge,
                        EventAction::Challenged,
                        why,
                        Some(r.rule.id),
                    ),
                };
                if out.is_some() {
                    return out;
                }
            }
        }

        let genuine = match self.bots(ctx, &site).await {
            Ok(g) => g,
            Err(r) => return Some(r),
        };

        let findings: Vec<Finding> = {
            let method = req.method.as_str().to_owned();
            let cfg = site.clone();
            let run = move |body: Bytes, headers: Vec<(String, String)>| {
                let r = waf_engine::Request {
                    method: &method,
                    path: &path,
                    query: &query,
                    headers: &headers,
                    body: &body,
                };
                waf_engine::inspect(&r, &cfg.cfg.policy).findings
            };
            if body.len() > OFFLOAD_BYTES {
                match tokio::task::spawn_blocking(move || run(body, headers)).await {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::error!("engine lỗi: {e}");
                        return Some(Reply::Status(400));
                    }
                }
            } else {
                run(body, headers)
            }
        };
        let top = findings.first();
        if let Some(f) = top {
            let why = Reason {
                category: f.category.as_str(),
                rule_id: f.rule_id,
                confidence: f.confidence,
                location: &f.location,
                evidence: &f.evidence,
            };
            let out = self.enforce(ctx, Reply::Block, EventAction::Blocked, why, None);
            let b = &p.auto_ban;
            if out.is_some()
                && b.enabled
                && self.state.limiter.hit(
                    site.cfg.id,
                    ctx.ip,
                    b.threshold.saturating_sub(1),
                    b.window_secs,
                )
            {
                self.state.limiter.ban(site.cfg.id, ctx.ip, b.ban_secs);
            }
            if out.is_some() {
                return out;
            }
        } else if opaque {
            let why = Reason::simple("protocol_violation", "PROTO-ENCODING", &encoding);
            if let Some(r) = self.enforce(ctx, Reply::Block, EventAction::Blocked, why, None) {
                return Some(r);
            }
        }

        let auto = p.bot_challenge
            && looks_automated(
                &ctx.ua,
                req.headers.contains_key(header::ACCEPT),
                req.headers.contains_key(header::ACCEPT_LANGUAGE),
            );
        if (p.under_attack || auto) && !genuine && !self.cleared(req, ctx, &site) {
            let why = Reason::simple(
                "bot",
                if p.under_attack {
                    "BOT-UNDER-ATTACK"
                } else {
                    "BOT-AUTOMATED"
                },
                "",
            );
            return self.enforce(
                ctx,
                Reply::Challenge,
                EventAction::Challenged,
                why,
                Some(site.cfg.id),
            );
        }
        None
    }

    async fn respond(&self, session: &mut Session, ctx: &Ctx, reply: Reply) -> Result<()> {
        let brand = ctx
            .site
            .as_ref()
            .map_or("HiTechCloud WAF", |s| s.cfg.brand.as_str())
            .to_owned();
        let id = ctx.id.to_string();
        let accept = hdr(session.req_header(), "accept").to_ascii_lowercase();
        let json = accept.contains("application/json") && !accept.contains("text/html");
        let policy = ctx.site.as_ref().map(|s| &s.cfg.policy);
        let (code, html) = match &reply {
            Reply::Block => (
                403,
                pages::blocked(
                    &id,
                    &brand,
                    policy.map_or(&Default::default(), |p| &p.block_page),
                ),
            ),
            Reply::Maintenance => (
                503,
                pages::maintenance(policy.map_or("", |p| &p.maintenance.message), &brand),
            ),
            Reply::TooMany => (429, pages::too_many(&id, &brand)),
            Reply::Challenge => {
                let req = session.req_header();
                let to = if req.method == Method::GET {
                    req.uri.path_and_query().map_or("/", |x| x.as_str())
                } else {
                    "/"
                };
                let rt = self.state.runtime.load();
                let puzzle = ctx
                    .site
                    .as_ref()
                    .map(|s| {
                        self.client(&rt.challenge_secret, ctx, s)
                            .issue(Utc::now().timestamp())
                    })
                    .unwrap_or_default();
                (
                    403,
                    pages::challenge(&puzzle, challenge::safe_redirect(to), &brand),
                )
            }
            Reply::Status(c) => (*c, pages::status(*c, &brand)),
            Reply::Redirect { code, .. } => (*code, String::new()),
            Reply::Text(t) => (200, t.clone()),
        };
        let (ct, body) = match &reply {
            Reply::Text(_) => ("text/plain; charset=utf-8", html),
            Reply::Redirect { .. } => ("text/plain", html),
            _ if json => {
                let err = match &reply {
                    Reply::Challenge => "challenge_required",
                    Reply::TooMany => "rate_limited",
                    Reply::Block => "blocked",
                    Reply::Maintenance => "maintenance",
                    _ => "unavailable",
                };
                (
                    "application/json",
                    serde_json::json!({ "error": err, "event_id": id }).to_string(),
                )
            }
            _ => ("text/html; charset=utf-8", html),
        };
        let mut h = ResponseHeader::build(code, Some(8))?;
        h.insert_header(header::CONTENT_TYPE, ct)?;
        h.insert_header(header::CONTENT_LENGTH, body.len().to_string())?;
        h.insert_header(header::CACHE_CONTROL, "no-store")?;
        h.insert_header("X-Request-Id", &id)?;
        h.insert_header("X-Content-Type-Options", "nosniff")?;
        match &reply {
            Reply::Redirect { to, cookie, .. } => {
                h.insert_header(header::LOCATION, to.as_str())?;
                if let Some(c) = cookie {
                    h.insert_header(header::SET_COOKIE, c.as_str())?;
                }
            }
            Reply::TooMany => h.insert_header(header::RETRY_AFTER, "30")?,
            Reply::Maintenance => h.insert_header(header::RETRY_AFTER, "600")?,
            _ => {}
        }
        let head = session.req_header().method == Method::HEAD;
        let empty = head || body.is_empty();
        session.write_response_header(Box::new(h), empty).await?;
        if !empty {
            session
                .write_response_body(Some(Bytes::from(body)), true)
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl ProxyHttp for Waf {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        let zero = IpAddr::from([0, 0, 0, 0]);
        Ctx {
            start: Instant::now(),
            id: Uuid::now_v7(),
            site: None,
            ip: zero,
            peer: zero,
            country: None,
            host: String::new(),
            tls: false,
            trusted: false,
            early: None,
            blocked: false,
            challenged: false,
            tried: Vec::new(),
            current: None,
            method: String::new(),
            uri: String::new(),
            ua: String::new(),
        }
    }

    async fn early_request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<()> {
        if let Some(a) = session.client_addr().and_then(|a| a.as_inet()) {
            ctx.peer = canonical(a.ip());
            ctx.ip = ctx.peer;
        }
        ctx.tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        let req = session.req_header();
        ctx.method = req.method.to_string();
        ctx.uri = req
            .uri
            .path_and_query()
            .map_or("/", |x| x.as_str())
            .to_owned();
        ctx.ua = hdr(req, "user-agent").to_owned();
        ctx.early = self.preflight(req, ctx);
        Ok(())
    }

    fn early_request_body_buffer_limit(&self, session: &Session, ctx: &Ctx) -> Option<usize> {
        let site = ctx.site.as_ref()?;
        let req = session.req_header();
        let grpc = site.cfg.policy.grpc_passthrough
            && hdr(req, "content-type").starts_with("application/grpc");
        if ctx.early.is_some() || ctx.trusted || grpc || session.is_upgrade_req() {
            return None;
        }
        Some(usize::try_from(site.cfg.policy.max_body_bytes).unwrap_or(DEFAULT_BODY_LIMIT))
    }

    fn early_request_body_buffer_timeout(&self, _: &Session, _: &Ctx) -> Option<Duration> {
        Some(Duration::from_secs(60))
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        let reply = match ctx.early.take() {
            Some(r) => Some(r),
            None if ctx.trusted => None,
            None => self.inspect(session, ctx).await,
        };
        match reply {
            Some(r) => {
                self.respond(session, ctx, r).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let site = ctx
            .site
            .clone()
            .ok_or_else(|| Error::new(ErrorType::HTTPStatus(404)))?;
        let mut last = String::from("chưa cấu hình upstream");
        while let Some(i) = self.state.resolver.pick(&site.cfg, ctx.ip, &ctx.tried) {
            ctx.tried.push(i);
            ctx.current = Some(i);
            let u = &site.cfg.upstreams[i];
            match self
                .state
                .resolver
                .resolve(u, site.cfg.allow_private_upstream)
                .await
            {
                Ok(addr) => {
                    let sni = u.sni.clone().unwrap_or_else(|| ctx.host.clone());
                    let mut peer = HttpPeer::new(addr, u.tls, sni)?;
                    let o = &mut peer.options;
                    o.connection_timeout = Some(Duration::from_secs(5));
                    o.total_connection_timeout = Some(Duration::from_secs(10));
                    o.read_timeout = Some(Duration::from_secs(120));
                    o.write_timeout = Some(Duration::from_secs(60));
                    o.idle_timeout = Some(Duration::from_secs(60));
                    o.verify_cert = u.tls_verify;
                    o.verify_hostname = u.tls_verify;
                    if u.tls && !session.is_upgrade_req() {
                        o.alpn = ALPN::H2H1;
                    }
                    return Ok(Box::new(peer));
                }
                Err(e) => {
                    self.state.resolver.mark_down(site.cfg.id, i);
                    last = e;
                }
            }
        }
        tracing::warn!(site = %site.cfg.id, "không có upstream: {last}");
        Err(Error::explain(ErrorType::HTTPStatus(502), last))
    }

    fn fail_to_connect(
        &self,
        _: &mut Session,
        _: &HttpPeer,
        ctx: &mut Ctx,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if let (Some(s), Some(i)) = (&ctx.site, ctx.current) {
            self.state.resolver.mark_down(s.cfg.id, i);
            // Chưa gửi gì tới upstream nên thử máy chủ khác luôn an toàn.
            e.set_retry(ctx.tried.len() < s.cfg.upstreams.len());
        }
        e
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        up: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        // Luôn gửi host đã dùng để chọn website, tránh hai bên hiểu khác nhau.
        let port = hdr(session.req_header(), "host")
            .rsplit_once(':')
            .map(|x| x.1)
            .filter(|p| p.parse::<u16>().is_ok());
        let host = match port {
            Some(p) if up.uri.host().is_none() => format!("{}:{p}", ctx.host),
            _ => ctx.host.clone(),
        };
        if up.version != Version::HTTP_2 && up.uri.host().is_some() {
            if let Ok(u) = up
                .uri
                .path_and_query()
                .map_or("/", |x| x.as_str())
                .parse::<Uri>()
            {
                up.set_uri(u);
            }
        }
        up.insert_header(header::HOST, &host)?;
        // Ghi đè để khách không giả mạo được IP; giữ chuỗi cũ chỉ khi đến từ proxy tin cậy.
        let xff = if ctx.ip != ctx.peer {
            format!("{}, {}", ctx.ip, ctx.peer)
        } else {
            ctx.ip.to_string()
        };
        up.insert_header("X-Forwarded-For", xff)?;
        up.insert_header("X-Real-IP", ctx.ip.to_string())?;
        up.insert_header("X-Forwarded-Proto", if ctx.tls { "https" } else { "http" })?;
        up.insert_header("X-Forwarded-Host", &host)?;
        up.insert_header("X-Request-Id", ctx.id.to_string())?;
        up.remove_header("Forwarded");
        // Không để lộ cookie thông hành cho ứng dụng.
        let cookies = hdr(session.req_header(), "cookie");
        if cookies.contains(COOKIE) {
            let kept: Vec<_> = cookies
                .split(';')
                .map(str::trim)
                .filter(|c| !c.starts_with(COOKIE))
                .collect();
            if kept.is_empty() {
                up.remove_header(&header::COOKIE);
            } else {
                up.insert_header(header::COOKIE, kept.join("; "))?;
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _: &mut Session,
        r: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        let Some(site) = &ctx.site else { return Ok(()) };
        let p = &site.cfg.policy;
        r.insert_header("X-Request-Id", ctx.id.to_string())?;
        if p.harden_headers {
            r.remove_header(&header::SERVER);
            for h in [
                "X-Powered-By",
                "X-AspNet-Version",
                "X-AspNetMvc-Version",
                "X-Generator",
            ] {
                r.remove_header(h);
            }
            let framed = r
                .headers
                .get_all(header::CONTENT_SECURITY_POLICY)
                .iter()
                .any(|v| v.to_str().is_ok_and(|v| v.contains("frame-ancestors")));
            for (k, v) in [
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                ("X-Frame-Options", "SAMEORIGIN"),
            ] {
                if !r.headers.contains_key(k) && !(k == "X-Frame-Options" && framed) {
                    r.insert_header(k, v)?;
                }
            }
        }
        if p.hsts && ctx.tls {
            r.insert_header(header::STRICT_TRANSPORT_SECURITY, "max-age=31536000")?;
        }
        Ok(())
    }

    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, ctx: &mut Ctx) -> FailToProxy {
        use pingora::{ErrorSource, ErrorType::*};
        let code = match (e.etype(), e.esource()) {
            (HTTPStatus(c), _) => *c,
            (
                ConnectTimedout | TLSHandshakeTimedout | ReadTimedout | WriteTimedout,
                ErrorSource::Upstream,
            ) => 504,
            (_, ErrorSource::Upstream) => 502,
            (WriteError | ReadError | ConnectionClosed, ErrorSource::Downstream) => 0,
            (_, ErrorSource::Downstream) => 400,
            _ => 502,
        };
        if code > 0 && session.response_written().is_none() {
            if let Err(e) = self.respond(session, ctx, Reply::Status(code)).await {
                tracing::debug!("không gửi được trang lỗi: {e}");
            }
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, _: Option<&Error>, ctx: &mut Ctx) {
        let Some(site) = &ctx.site else { return };
        self.state.telemetry.record(
            site.cfg.id,
            Sample {
                status: session.response_written().map_or(0, |r| r.status.as_u16()),
                blocked: ctx.blocked,
                challenged: ctx.challenged,
                bytes_out: session.body_bytes_sent() as u64,
                latency_ms: ctx.start.elapsed().as_millis() as u64,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_types::{Policy, RealIp, SiteConfig, Snapshot};

    fn site(real_ip: RealIp) -> Arc<Site> {
        let cfg = SiteConfig {
            id: Uuid::new_v4(),
            org_id: Uuid::new_v4(),
            name: "t".into(),
            domains: vec!["a.vn".into(), "*.b.vn".into()],
            upstreams: vec![],
            lb: Default::default(),
            policy: Policy {
                real_ip,
                ..Default::default()
            },
            suspended: false,
            allow_private_upstream: false,
            rules: vec![],
            ip_entries: vec![],
            rate_limits: vec![],
            brand: "x".into(),
        };
        let rt = crate::runtime::Runtime::build(Snapshot {
            sites: vec![cfg],
            ..Default::default()
        });
        assert!(
            rt.site("x.b.vn").is_some()
                && rt.site("b.vn").is_none()
                && rt.site("x.y.b.vn").is_none()
        );
        rt.site("a.vn").unwrap()
    }

    fn req(h: &[(&'static str, &str)]) -> RequestHeader {
        let mut r = RequestHeader::build("GET", b"/", None).unwrap();
        h.iter().for_each(|(k, v)| {
            r.append_header(*k, *v).unwrap();
        });
        r
    }

    #[test]
    fn spoofed_forwarded_header_is_ignored() {
        let s = site(RealIp {
            header: Some("X-Forwarded-For".into()),
            trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
        });
        let r = req(&[("X-Forwarded-For", "6.6.6.6, 1.2.3.4, 10.0.0.5")]);
        assert_eq!(
            real_ip(&r, &s, "10.0.0.1".parse().unwrap()),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            real_ip(&r, &s, "9.9.9.9".parse().unwrap()),
            "9.9.9.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            real_ip(&r, &site(RealIp::default()), "10.0.0.1".parse().unwrap()),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn host_parsing() {
        assert_eq!(
            request_host(&req(&[("Host", "A.vn:8080")])).as_deref(),
            Some("a.vn")
        );
        assert_eq!(
            request_host(&req(&[("Host", "a.vn."),])).as_deref(),
            Some("a.vn")
        );
        assert!(request_host(&req(&[("Host", "a.vn"), ("Host", "b.vn")])).is_none());
        assert!(request_host(&req(&[])).is_none());
    }

    #[test]
    fn inflates_with_limit() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(&vec![b'a'; 100_000]).unwrap();
        let z = e.finish().unwrap();
        assert_eq!(inflate("gzip", &z, 200_000).unwrap().len(), 100_000);
        assert!(inflate("gzip", &z, 50_000).is_err(), "bom nén");
        assert!(inflate("br", b"xx", 100).is_err());
    }
}
