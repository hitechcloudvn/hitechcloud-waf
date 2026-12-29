//! Biên dịch và đánh giá quy tắc tuỳ chỉnh.

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use std::net::IpAddr;
use waf_types::{Condition, Rule, RuleAction, RuleField, RuleOp};

pub const MAX_CONDITIONS: usize = 20;
pub const MAX_VALUES: usize = 1000;
const REGEX_SIZE: usize = 1 << 20;

pub struct RuleCtx<'a> {
    pub ip: IpAddr,
    pub country: Option<&'a str>,
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
}

enum Matcher {
    Texts(Vec<String>),
    Nets(Vec<IpNet>),
    Regex(Regex),
    None,
}

struct Cond {
    field: RuleField,
    name: String,
    op: RuleOp,
    m: Matcher,
}

pub struct CompiledRule {
    pub rule: Rule,
    conds: Vec<Cond>,
}

pub fn parse_net(s: &str) -> Result<IpNet, String> {
    let s = s.trim();
    s.parse::<IpNet>()
        .map(|n| n.trunc())
        .or_else(|_| {
            s.parse::<IpAddr>()
                .map(|ip| IpNet::from(waf_types::net::canonical(ip)))
        })
        .map_err(|_| format!("'{s}' không phải IP hoặc CIDR hợp lệ"))
}

fn compile_cond(c: &Condition) -> Result<Cond, String> {
    let needs_name = matches!(c.field, RuleField::Header | RuleField::Cookie);
    let name = c.name.clone().unwrap_or_default();
    if needs_name && name.trim().is_empty() {
        return Err("điều kiện header/cookie cần trường name".into());
    }
    let presence = matches!(c.op, RuleOp::Exists | RuleOp::NotExists);
    if !presence && c.values.is_empty() {
        return Err("điều kiện cần ít nhất một giá trị".into());
    }
    if c.values.len() > MAX_VALUES {
        return Err(format!("mỗi điều kiện tối đa {MAX_VALUES} giá trị"));
    }
    let m = if presence {
        Matcher::None
    } else if c.field == RuleField::Ip {
        if !matches!(
            c.op,
            RuleOp::In | RuleOp::NotIn | RuleOp::Equals | RuleOp::NotEquals
        ) {
            return Err("trường ip chỉ hỗ trợ in, not_in, equals, not_equals".into());
        }
        Matcher::Nets(
            c.values
                .iter()
                .map(|v| parse_net(v))
                .collect::<Result<_, _>>()?,
        )
    } else if c.op == RuleOp::Regex {
        if c.values.len() != 1 {
            return Err("toán tử regex nhận đúng một biểu thức".into());
        }
        Matcher::Regex(
            RegexBuilder::new(&c.values[0])
                .size_limit(REGEX_SIZE)
                .dfa_size_limit(REGEX_SIZE)
                .build()
                .map_err(|e| format!("regex không hợp lệ: {e}"))?,
        )
    } else {
        Matcher::Texts(c.values.iter().map(|v| v.to_lowercase()).collect())
    };
    Ok(Cond {
        field: c.field,
        name,
        op: c.op,
        m,
    })
}

impl CompiledRule {
    pub fn compile(rule: Rule) -> Result<Self, String> {
        if rule.conditions.is_empty() {
            return Err("quy tắc cần ít nhất một điều kiện".into());
        }
        if rule.conditions.len() > MAX_CONDITIONS {
            return Err(format!("tối đa {MAX_CONDITIONS} điều kiện mỗi quy tắc"));
        }
        let conds = rule
            .conditions
            .iter()
            .map(compile_cond)
            .collect::<Result<_, _>>()?;
        Ok(Self { rule, conds })
    }

    pub fn matches(&self, ctx: &RuleCtx) -> bool {
        self.rule.expires_at.is_none_or(|t| t > chrono::Utc::now())
            && self.conds.iter().all(|c| c.eval(ctx))
    }

    pub fn action(&self) -> RuleAction {
        self.rule.action
    }

    pub fn needs_body(&self) -> bool {
        self.conds.iter().any(|c| c.field == RuleField::Body)
    }
}

impl Cond {
    fn eval(&self, x: &RuleCtx) -> bool {
        if let Matcher::Nets(n) = &self.m {
            let inside = n.iter().any(|n| n.contains(&x.ip));
            return inside == matches!(self.op, RuleOp::In | RuleOp::Equals);
        }
        let header = |n: &str| {
            x.headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
        };
        let vals: Vec<String> = match self.field {
            RuleField::Ip => vec![x.ip.to_string()],
            RuleField::Country => x.country.map(str::to_owned).into_iter().collect(),
            RuleField::Host => vec![x.host.to_owned()],
            RuleField::Method => vec![x.method.to_owned()],
            RuleField::Path => vec![x.path.to_owned()],
            RuleField::Query => vec![x.query.to_owned()],
            RuleField::UserAgent => header("user-agent"),
            RuleField::Header => header(&self.name),
            RuleField::Cookie => header("cookie")
                .iter()
                .flat_map(|h| h.split(';').map(str::to_owned).collect::<Vec<_>>())
                .filter_map(|p| {
                    p.split_once('=')
                        .filter(|(k, _)| k.trim() == self.name)
                        .map(|(_, v)| v.trim().to_owned())
                })
                .collect(),
            RuleField::Body => vec![String::from_utf8_lossy(x.body).into_owned()],
        };
        let hit = |f: &dyn Fn(&str, &str) -> bool| match &self.m {
            Matcher::Texts(ts) => vals.iter().any(|v| {
                let v = v.to_lowercase();
                ts.iter().any(|t| f(&v, t))
            }),
            _ => false,
        };
        match self.op {
            RuleOp::Exists => vals.iter().any(|v| !v.is_empty()),
            RuleOp::NotExists => vals.iter().all(|v| v.is_empty()),
            RuleOp::Equals | RuleOp::In => hit(&|a, b| a == b),
            RuleOp::NotEquals | RuleOp::NotIn => !hit(&|a, b| a == b),
            RuleOp::Contains => hit(&|a, b| a.contains(b)),
            RuleOp::NotContains => !hit(&|a, b| a.contains(b)),
            RuleOp::StartsWith => hit(&|a, b| a.starts_with(b)),
            RuleOp::EndsWith => hit(&|a, b| a.ends_with(b)),
            RuleOp::Regex => {
                matches!(&self.m, Matcher::Regex(r) if vals.iter().any(|v| r.is_match(v)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(json: &str) -> Result<CompiledRule, String> {
        let conditions = serde_json::from_str(json).unwrap();
        CompiledRule::compile(Rule {
            id: Default::default(),
            name: "t".into(),
            priority: 1,
            action: RuleAction::Block,
            conditions,
            expires_at: None,
        })
    }

    #[test]
    fn evaluates_all_conditions() {
        let h = vec![("Cookie".to_string(), "a=1; role=Admin".to_string())];
        let ctx = RuleCtx {
            ip: "10.1.2.3".parse().unwrap(),
            country: Some("VN"),
            method: "GET",
            host: "a.vn",
            path: "/admin/x",
            query: "",
            headers: &h,
            body: b"",
        };
        let r = r#"[{"field":"ip","op":"in","values":["10.0.0.0/8"]},{"field":"path","op":"starts_with","values":["/Admin"]},{"field":"cookie","name":"role","op":"equals","values":["admin"]}]"#;
        assert!(rule(r).unwrap().matches(&ctx));
        assert!(
            !rule(r#"[{"field":"country","op":"not_in","values":["vn","sg"]}]"#)
                .unwrap()
                .matches(&ctx)
        );
        assert!(
            rule(r#"[{"field":"header","name":"x-key","op":"not_exists"}]"#)
                .unwrap()
                .matches(&ctx)
        );
    }

    #[test]
    fn rejects_bad_rules() {
        assert!(rule("[]").is_err());
        assert!(rule(r#"[{"field":"path","op":"regex","values":["("]}]"#).is_err());
        assert!(
            rule(r#"[{"field":"path","op":"regex","values":["((a{100}){100}){100}"]}]"#).is_err()
        );
        assert!(rule(r#"[{"field":"ip","op":"in","values":["999.1.1.1"]}]"#).is_err());
        assert!(rule(r#"[{"field":"header","op":"exists"}]"#).is_err());
    }
}
