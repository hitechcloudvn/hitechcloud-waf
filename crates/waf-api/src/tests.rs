//! Kiểm thử tích hợp trên PostgreSQL thật. Mỗi test dùng một cơ sở dữ liệu riêng do `sqlx::test` tạo.

use crate::{auth::hash_token, routes::auth::bootstrap, state::*};
use axum::{
    body::Body,
    extract::connect_info::MockConnectInfo,
    http::{header, Request, Response},
    Router,
};
use clap::Parser;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::net::SocketAddr;
use tower::ServiceExt;
use uuid::Uuid;

const PASS: &str = "mat-khau-Rat-Manh-1";

struct T {
    app: App,
    r: Router,
    /// Cookie quản trị nền tảng.
    root: String,
}

async fn setup(db: PgPool) -> T {
    let cfg = Config::parse_from([
        "waf-api",
        "--database-url",
        "x",
        "--secret-key",
        "0123456789abcdef0123456789abcdef",
        "--admin-email",
        "Root@Example.vn",
        "--public-url",
        "https://waf.example.vn",
    ]);
    let app = App::new(cfg, db).unwrap();
    bootstrap(&app).await.unwrap();
    bootstrap(&app).await.unwrap();
    let r = crate::router(app.clone())
        .layer(MockConnectInfo(SocketAddr::from(([198, 51, 100, 7], 1234))));
    let mut t = T {
        app,
        r,
        root: String::new(),
    };
    sqlx::query("UPDATE users SET activation_hash = $1")
        .bind(hash_token("boot"))
        .execute(&t.app.db)
        .await
        .unwrap();
    t.root = t.activate("boot", "root@example.vn").await;
    t
}

impl T {
    async fn raw(
        &self,
        method: &str,
        path: &str,
        auth: &str,
        body: Option<Value>,
    ) -> Response<Body> {
        let mut q = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("x-requested-with", "test");
        if auth.starts_with("hwaf_") && !auth.contains('=') {
            q = q.header(header::AUTHORIZATION, format!("Bearer {auth}"));
        } else if !auth.is_empty() {
            q = q.header(header::COOKIE, auth);
        }
        let b = match body {
            Some(v) => {
                q = q.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        self.r.clone().oneshot(q.body(b).unwrap()).await.unwrap()
    }

    async fn call(&self, method: &str, path: &str, auth: &str, body: Value) -> (u16, Value) {
        let r = self
            .raw(method, path, auth, (!body.is_null()).then_some(body))
            .await;
        let s = r.status().as_u16();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    async fn ok(&self, method: &str, path: &str, auth: &str, body: Value) -> Value {
        let (s, v) = self.call(method, path, auth, body).await;
        assert!((200..300).contains(&s), "{method} {path}: {s} {v}");
        v
    }

    async fn status(&self, method: &str, path: &str, auth: &str, body: Value) -> u16 {
        self.call(method, path, auth, body).await.0
    }

    async fn activate(&self, token: &str, email: &str) -> String {
        self.ok(
            "POST",
            "/auth/activate",
            "",
            json!({ "token": token, "password": PASS }),
        )
        .await;
        self.login(email).await
    }

    async fn login(&self, email: &str) -> String {
        let r = self
            .raw(
                "POST",
                "/auth/login",
                "",
                Some(json!({ "email": email, "password": PASS })),
            )
            .await;
        assert_eq!(r.status(), 204, "{email}");
        let c = r.headers()[header::SET_COOKIE].to_str().unwrap().to_owned();
        assert!(c.contains("HttpOnly") && c.contains("Secure") && c.contains("SameSite=Strict"));
        c.split(';').next().unwrap().to_owned()
    }

    async fn role(&self, auth: &str, org: &str, name: &str) -> String {
        let v = self
            .ok("GET", &format!("/roles?org_id={org}"), auth, Value::Null)
            .await;
        v.as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {v}"))["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Tạo người dùng rồi kích hoạt, trả về cookie.
    async fn user(&self, by: &str, org: &str, role: &str, email: &str) -> String {
        let role = self.role(by, org, role).await;
        let v = self
            .ok(
                "POST",
                "/users",
                by,
                json!({ "org_id": org, "role_id": role, "email": email, "name": email }),
            )
            .await;
        self.activate(v["url"].as_str().unwrap().split('#').nth(1).unwrap(), email)
            .await
    }

    async fn plan(&self, auth: &str, kind: &str) -> String {
        let v = self.ok("GET", "/plans", auth, Value::Null).await;
        v.as_array()
            .unwrap()
            .iter()
            .filter(|p| p["kind"] == kind)
            .max_by_key(|p| p["max_sites"].as_i64())
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn org(&self, auth: &str, kind: &str, name: &str, plan: &str) -> String {
        self.ok(
            "POST",
            "/organizations",
            auth,
            json!({ "name": name, "kind": kind, "plan_id": plan }),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn site(&self, auth: &str, org: &str, domain: &str) -> Value {
        self.ok("POST", "/sites", auth, site(org, domain)).await
    }

    async fn snapshot(&self) -> waf_types::Snapshot {
        let v: i64 = sqlx::query_scalar("SELECT version FROM config_state")
            .fetch_one(&self.app.db)
            .await
            .unwrap();
        crate::snapshot::set_version(&self.app, v);
        serde_json::from_slice(&self.app.snapshot_json().await.unwrap()).unwrap()
    }
}

fn site(org: &str, domain: &str) -> Value {
    json!({ "org_id": org, "name": domain, "domains": [domain], "upstreams": [{ "host": "1.1.1.1", "port": 80 }] })
}

fn plan(kind: &str, sites: i32, features: &[&str]) -> Value {
    json!({ "kind": kind, "name": Uuid::new_v4().to_string(), "max_sites": sites, "max_clients": 2, "max_rules": 2, "monthly_requests": 1000, "retention_days": 7, "features": features })
}

/// Hai đại lý, mỗi đại lý một khách hàng có website, quy tắc và IP riêng.
struct Two {
    r1: String,
    c1: String,
    r1_auth: String,
    c1_auth: String,
    c2: String,
    site2: String,
    /// Đường dẫn tới tài nguyên của khách hàng thuộc đại lý 2.
    foreign: Vec<String>,
}

async fn two(t: &T) -> Two {
    let rp = t.plan(&t.root, "reseller").await;
    let mut out = vec![];
    for n in ["1", "2"] {
        let r = t
            .org(&t.root, "reseller", &format!("Đại lý {n}"), &rp)
            .await;
        let ra = t
            .user(&t.root, &r, "Chủ đại lý", &format!("r{n}@x.vn"))
            .await;
        let cp = t
            .ok(
                "POST",
                "/plans",
                &ra,
                plan(
                    "client",
                    5,
                    &["custom_rules", "api_access", "webhooks", "rate_limiting"],
                ),
            )
            .await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let c = t.org(&ra, "client", &format!("Khách {n}"), &cp).await;
        let ca = t.user(&ra, &c, "Chủ sở hữu", &format!("c{n}@x.vn")).await;
        let s = t.site(&ca, &c, &format!("shop{n}.vn")).await;
        let sid = s["id"].as_str().unwrap().to_owned();
        let rule = t.ok("POST", "/rules", &ca, json!({ "name": "chặn admin", "action": "block", "conditions": [{ "field": "path", "op": "starts_with", "values": ["/admin"] }] })).await;
        t.ok(
            "POST",
            "/ip-entries",
            &ca,
            json!({ "kind": "deny", "nets": ["203.0.113.0/24"], "note": n }),
        )
        .await;
        let limit = t.ok("POST", &format!("/sites/{sid}/rate-limits"), &ca, json!({ "name": "đăng nhập", "path_prefix": "/login", "requests": 5, "window_secs": 60, "action": "block" })).await;
        let hook = t
            .ok(
                "POST",
                "/webhooks",
                &ca,
                json!({ "name": "h", "url": "https://example.com/x", "topics": ["attack_spike"] }),
            )
            .await;
        let ip = t.ok("GET", "/ip-entries", &ca, Value::Null).await["data"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let user = t.ok("GET", "/users", &ca, Value::Null).await["data"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let id = |v: &Value| v["id"].as_str().unwrap().to_owned();
        let foreign = vec![
            format!("/organizations/{r}"),
            format!("/organizations/{c}"),
            format!("/plans/{cp}"),
            format!("/users/{user}"),
            format!("/sites/{sid}"),
            format!(
                "/sites/{sid}/domains/{}",
                s["domains"][0]["id"].as_str().unwrap()
            ),
            format!("/sites/{sid}/rate-limits/{}", id(&limit)),
            format!("/rules/{}", id(&rule)),
            format!("/ip-entries/{ip}"),
            format!("/webhooks/{}", id(&hook)),
        ];
        out.push((r, c, ra, ca, sid, foreign));
    }
    let b = out.pop().unwrap();
    let a = out.pop().unwrap();
    Two {
        r1: a.0,
        c1: a.1,
        r1_auth: a.2,
        c1_auth: a.3,
        c2: b.1,
        site2: b.4,
        foreign: b.5,
    }
}

#[sqlx::test]
async fn every_operation_requires_auth_and_never_crashes(db: PgPool) {
    let t = setup(db).await;
    let doc = serde_json::to_value(crate::api().1).unwrap();
    let mut n = 0;
    for (path, ops) in doc["paths"].as_object().unwrap() {
        let mut p = path.clone();
        while let (Some(a), Some(b)) = (p.find('{'), p.find('}')) {
            p.replace_range(a..=b, &Uuid::new_v4().to_string());
        }
        for (m, op) in ops.as_object().unwrap() {
            let m = m.to_uppercase();
            n += 1;
            assert!(
                op["summary"].as_str().is_some_and(|s| !s.is_empty()),
                "{m} {path} thiếu mô tả"
            );
            let public = op["security"] == json!([{}]);
            let s = t.status(&m, &p, "", json!({})).await;
            assert_eq!(!public, s == 401, "{m} {path}: {s}");
            if path != "/auth/logout" {
                let s = t.status(&m, &p, &t.root, json!({})).await;
                assert!(s < 500, "{m} {path}: {s}");
            }
        }
    }
    assert!(n > 50, "chỉ có {n} thao tác");
}

#[sqlx::test]
async fn tenants_are_isolated(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let empty = json!({});
    for auth in [&w.r1_auth, &w.c1_auth] {
        for p in &w.foreign {
            for m in ["GET", "PATCH", "PUT", "DELETE"] {
                let body = if m == "PUT" && p.contains("plans") {
                    plan("client", 1, &[])
                } else if m == "PUT" && p.contains("limits") {
                    json!({ "name": "x", "requests": 5, "window_secs": 60, "action": "block" })
                } else if m == "PUT" {
                    json!({ "name": "h", "url": "https://example.com/y", "topics": ["attack_spike"] })
                } else {
                    empty.clone()
                };
                let s = t.status(m, p, auth, body).await;
                assert!(matches!(s, 403..=405), "{m} {p}: {s}");
            }
        }
        for (p, b) in [
            ("/sites".to_owned(), site(&w.c2, "hack.vn")),
            (
                format!("/sites/{}/domains", w.site2),
                json!({ "domain": "hack.vn" }),
            ),
            (
                "/rules".into(),
                json!({ "site_id": w.site2, "name": "x", "action": "allow", "conditions": [{ "field": "path", "op": "starts_with", "values": ["/"] }] }),
            ),
            (
                "/ip-entries".into(),
                json!({ "org_id": w.c2, "kind": "allow", "nets": ["0.0.0.0/0"] }),
            ),
            (
                "/tools/inspect".into(),
                json!({ "site_id": w.site2, "uri": "/" }),
            ),
        ] {
            assert_eq!(t.status("POST", &p, auth, b).await, 404, "{p}");
        }
        for p in [
            "/sites",
            "/rules",
            "/ip-entries",
            "/users",
            "/audit-logs",
            "/certificates",
            "/webhooks",
            "/events",
        ] {
            let v = t.ok("GET", p, auth, Value::Null).await.to_string();
            assert!(
                !v.contains(&w.c2) && !v.contains("c2@x.vn") && !v.contains("shop2"),
                "{p} lộ dữ liệu: {v}"
            );
        }
        for p in ["/sites", "/users", "/rules"] {
            assert_eq!(
                t.ok("GET", &format!("{p}?org_id={}", w.c2), auth, Value::Null)
                    .await["total"],
                0,
                "{p}"
            );
        }
        assert_eq!(t.status("GET", "/nodes", auth, Value::Null).await, 403);
    }
    // Đại lý thấy và quản lý được khách của mình; nền tảng thấy tất cả.
    assert_eq!(
        t.ok("GET", "/sites", &w.r1_auth, Value::Null).await["total"],
        1
    );
    assert_eq!(
        t.ok("GET", "/sites", &t.root, Value::Null).await["total"],
        2
    );
    t.site(&w.r1_auth, &w.c1, "them.vn").await;
}

#[sqlx::test]
async fn privileges_cannot_be_escalated(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let c = &w.c1_auth;
    // Vai trò: không nhận quyền của cấp khác, không gán vai trò cấp khác.
    assert_eq!(
        t.status(
            "POST",
            "/roles",
            c,
            json!({ "name": "x", "permissions": ["nodes.write"] })
        )
        .await,
        422
    );
    let boss = t
        .role(
            &t.root,
            t.ok("GET", "/auth/me", &t.root, Value::Null).await["org_id"]
                .as_str()
                .unwrap(),
            "Quản trị cấp cao",
        )
        .await;
    assert_eq!(
        t.status(
            "POST",
            "/users",
            c,
            json!({ "role_id": boss, "email": "a@x.vn", "name": "a" })
        )
        .await,
        422
    );
    // Người chỉ có users.write không tạo được người mạnh hơn mình, kể cả qua sửa vai trò.
    let r = t
        .ok(
            "POST",
            "/roles",
            c,
            json!({ "name": "nhân sự", "permissions": ["users.read", "users.write"] }),
        )
        .await;
    let hr = t.user(c, &w.c1, "nhân sự", "hr@x.vn").await;
    let owner = t.role(c, &w.c1, "Chủ sở hữu").await;
    assert_eq!(
        t.status(
            "POST",
            "/users",
            &hr,
            json!({ "role_id": owner, "email": "b@x.vn", "name": "b" })
        )
        .await,
        403
    );
    assert_eq!(t.status("PUT", &format!("/roles/{}", r["id"].as_str().unwrap()), &hr, json!({ "name": "nhân sự", "permissions": ["users.read", "users.write", "sites.write"] })).await, 403);
    let users = t.ok("GET", "/users", &hr, Value::Null).await;
    let id_of = |mail: &str| {
        users["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["email"] == mail)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    for (m, p) in [("POST", "/reset-link"), ("PATCH", ""), ("DELETE", "")] {
        assert_eq!(
            t.status(
                m,
                &format!("/users/{}{p}", id_of("c1@x.vn")),
                &hr,
                json!({ "status": "disabled" })
            )
            .await,
            403,
            "{m}"
        );
    }
    assert_eq!(
        t.status(
            "PATCH",
            &format!("/users/{}", id_of("hr@x.vn")),
            &hr,
            json!({ "role_id": owner })
        )
        .await,
        403
    );
    // Vai trò hệ thống không sửa được.
    assert_eq!(
        t.status("DELETE", &format!("/roles/{owner}"), c, Value::Null)
            .await,
        404
    );
    // Khách hàng và đại lý không tự nâng gói, không tự mở mạng nội bộ.
    assert_eq!(
        t.status(
            "PATCH",
            &format!("/organizations/{}", w.c1),
            c,
            json!({ "allow_private_upstream": true })
        )
        .await,
        403
    );
    let own = format!("/organizations/{}", w.r1);
    for b in [
        json!({ "allow_private_upstream": true }),
        json!({ "plan_id": Uuid::nil() }),
        json!({ "status": "active" }),
        json!({ "panel_domain": "waf.example.vn" }),
    ] {
        assert_eq!(
            t.status("PATCH", &own, &w.r1_auth, b.clone()).await,
            403,
            "{b}"
        );
    }
    assert_eq!(
        t.status(
            "POST",
            "/organizations",
            &w.r1_auth,
            json!({ "name": "x", "kind": "reseller", "plan_id": Uuid::nil() })
        )
        .await,
        422
    );
    assert_eq!(
        t.status("POST", "/plans", &w.r1_auth, plan("reseller", 1, &[]))
            .await,
        422
    );
    assert_eq!(
        t.status("POST", "/plans", &w.r1_auth, {
            let mut p = plan("client", 1, &[]);
            p["retention_days"] = json!(365);
            p
        })
        .await,
        402
    );
    // Không ép xác minh tên miền được.
    let s = t.ok("GET", "/sites", c, Value::Null).await["data"][0].clone();
    let v = format!(
        "/sites/{}/domains/{}/verify",
        s["id"].as_str().unwrap(),
        s["domains"][0]["id"].as_str().unwrap()
    );
    assert_eq!(t.status("POST", &v, c, json!({ "force": true })).await, 403);
    // Không tự khoá hết quản trị viên.
    assert_eq!(
        t.status(
            "DELETE",
            &format!("/users/{}", id_of("c1@x.vn")),
            c,
            Value::Null
        )
        .await,
        403
    );
}

#[sqlx::test]
async fn api_keys_are_limited_and_revocable(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let k = t
        .ok(
            "POST",
            "/api-keys",
            &w.c1_auth,
            json!({ "name": "ci", "permissions": ["sites.read", "apikeys.write"] }),
        )
        .await;
    let key = k["key"].as_str().unwrap();
    assert!(!t
        .ok("GET", "/api-keys", &w.c1_auth, Value::Null)
        .await
        .to_string()
        .contains(key));
    t.ok("GET", "/sites", key, Value::Null).await;
    assert_eq!(t.status("GET", "/rules", key, Value::Null).await, 403);
    assert_eq!(
        t.status("POST", "/sites", key, site(&w.c1, "k.vn")).await,
        403
    );
    // Khoá API không sinh khoá khác, không đổi được danh tính.
    assert_eq!(
        t.status(
            "POST",
            "/api-keys",
            key,
            json!({ "name": "x", "permissions": ["sites.read"] })
        )
        .await,
        403
    );
    assert_eq!(
        t.status("POST", "/auth/totp/setup", key, Value::Null).await,
        403
    );
    // Hạ gói mất api_access thì khoá ngừng hoạt động ngay.
    sqlx::query(
        "UPDATE plans SET features = array_remove(features, 'api_access') WHERE kind = 'client'",
    )
    .execute(&t.app.db)
    .await
    .unwrap();
    assert_eq!(t.status("GET", "/sites", key, Value::Null).await, 402);
    sqlx::query("UPDATE plans SET features = features || '{api_access}' WHERE kind = 'client'")
        .execute(&t.app.db)
        .await
        .unwrap();
    // Tạm ngưng đại lý khoá cả khách hàng.
    t.ok(
        "PATCH",
        &format!("/organizations/{}", w.r1),
        &t.root,
        json!({ "status": "suspended" }),
    )
    .await;
    assert_eq!(t.status("GET", "/sites", key, Value::Null).await, 401);
    assert_eq!(
        t.status("GET", "/sites", &w.c1_auth, Value::Null).await,
        401
    );
    t.ok(
        "PATCH",
        &format!("/organizations/{}", w.r1),
        &t.root,
        json!({ "status": "active" }),
    )
    .await;
    t.ok(
        "DELETE",
        &format!("/api-keys/{}", k["id"].as_str().unwrap()),
        &w.c1_auth,
        Value::Null,
    )
    .await;
    assert_eq!(t.status("GET", "/sites", key, Value::Null).await, 401);
}

#[sqlx::test]
async fn sessions_csrf_lockout_and_totp(db: PgPool) {
    let t = setup(db).await;
    let q = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/logout")
        .header(header::COOKIE, &t.root)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        t.r.clone().oneshot(q).await.unwrap().status(),
        403,
        "thiếu X-Requested-With phải bị chặn"
    );
    // POST kèm header đổi phương thức chạy đúng nhánh PATCH và vẫn qua kiểm tra CSRF.
    let org = t.ok("GET", "/auth/me", &t.root, Value::Null).await["org_id"].clone();
    for (method, over, csrf, want) in [
        ("POST", "PATCH", true, 200),
        ("POST", "PATCH", false, 403),
        ("POST", "DELETE", true, 405),
        ("GET", "PATCH", true, 200),
    ] {
        let mut q = Request::builder()
            .method(method)
            .uri(format!("/api/v1/organizations/{}", org.as_str().unwrap()))
            .header(header::COOKIE, &t.root)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-http-method-override", over);
        if csrf {
            q = q.header("x-requested-with", "app");
        }
        let r = t.r.clone().oneshot(q.body(Body::from("{}")).unwrap()).await;
        assert_eq!(r.unwrap().status(), want, "{method} {over} {csrf}");
    }
    // Liên kết kích hoạt chỉ dùng một lần.
    assert_eq!(
        t.status(
            "POST",
            "/auth/activate",
            "",
            json!({ "token": "boot", "password": PASS })
        )
        .await,
        422
    );

    let s = t.ok("POST", "/auth/totp/setup", &t.root, Value::Null).await;
    let secret = unbase32(s["secret"].as_str().unwrap());
    let now = chrono::Utc::now().timestamp();
    let code = |step: i64| crate::auth::totp::code(&secret, step);
    t.ok(
        "POST",
        "/auth/totp/enable",
        &t.root,
        json!({ "code": code(now / 30) }),
    )
    .await;
    let login = |c: Value| json!({ "email": "root@example.vn", "password": PASS, "totp": c });
    assert_eq!(
        t.call("POST", "/auth/login", "", login(Value::Null))
            .await
            .1["code"],
        "totp_required"
    );
    assert_eq!(
        t.call("POST", "/auth/login", "", login(json!(code(now / 30))))
            .await
            .1["code"],
        "totp_invalid",
        "mã đã dùng không dùng lại được"
    );
    assert_eq!(
        t.status("POST", "/auth/login", "", login(json!(code(now / 30 + 1))))
            .await,
        204
    );

    let mut last = 0;
    for _ in 0..12 {
        last = t
            .status(
                "POST",
                "/auth/login",
                "",
                json!({ "email": "nobody@x.vn", "password": "sai" }),
            )
            .await;
    }
    assert_eq!(last, 429);
    t.ok("POST", "/auth/logout", &t.root, Value::Null).await;
    assert_eq!(t.status("GET", "/auth/me", &t.root, Value::Null).await, 401);
}

fn unbase32(s: &str) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0, vec![]);
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = if c.is_ascii_uppercase() {
            c - b'A'
        } else {
            c - b'2' + 26
        };
        acc = acc << 5 | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

#[sqlx::test]
async fn quotas_hold_under_concurrency(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let p = t
        .ok(
            "POST",
            "/plans",
            &w.r1_auth,
            plan("client", 3, &["custom_rules"]),
        )
        .await;
    let c = t
        .org(&w.r1_auth, "client", "Nhỏ", p["id"].as_str().unwrap())
        .await;
    let reqs = (0..8).map(|i| {
        t.call("POST", "/sites", &w.r1_auth, site(&c, &format!("s{i}.vn")))
            .boxed()
    });
    let codes: Vec<u16> = futures_join(reqs).await;
    assert_eq!(codes.iter().filter(|c| **c == 201).count(), 3, "{codes:?}");
    assert!(codes.iter().all(|c| matches!(c, 201 | 402)), "{codes:?}");
    let rule = json!({ "org_id": c, "name": "r", "action": "block", "conditions": [{ "field": "path", "op": "starts_with", "values": ["/a"] }] });
    let codes =
        futures_join((0..5).map(|_| t.call("POST", "/rules", &w.r1_auth, rule.clone()).boxed()))
            .await;
    assert_eq!(codes.iter().filter(|c| **c == 201).count(), 2, "{codes:?}");
    // Tính năng ngoài gói.
    let s = t
        .ok(
            "GET",
            &format!("/sites?org_id={c}"),
            &w.r1_auth,
            Value::Null,
        )
        .await["data"][0]
        .clone();
    let sp = format!("/sites/{}", s["id"].as_str().unwrap());
    assert_eq!(
        t.status(
            "PATCH",
            &sp,
            &w.r1_auth,
            json!({ "policy": { "under_attack": true } })
        )
        .await,
        402
    );
    assert_eq!(
        t.status(
            "PATCH",
            &sp,
            &w.r1_auth,
            json!({ "policy": { "geo": { "mode": "deny", "countries": ["KP"] } } })
        )
        .await,
        402
    );
    // Dữ liệu sai.
    for b in [
        json!({ "upstreams": [] }),
        json!({ "upstreams": [{ "host": "169.254.169.254", "port": 80 }] }),
        json!({ "policy": { "max_body_bytes": 0 } }),
        json!({ "nope": 1 }),
    ] {
        assert_eq!(
            t.status("PATCH", &sp, &w.r1_auth, b.clone()).await,
            422,
            "{b}"
        );
    }
    assert_eq!(
        t.status(
            "POST",
            "/ip-entries",
            &w.r1_auth,
            json!({ "kind": "deny", "nets": ["0.0.0.0/0"] })
        )
        .await,
        422
    );
}

type Fut<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = (u16, Value)> + Send + 'a>>;
trait Boxed<'a> {
    fn boxed(self) -> Fut<'a>;
}
impl<'a, F: std::future::Future<Output = (u16, Value)> + Send + 'a> Boxed<'a> for F {
    fn boxed(self) -> Fut<'a> {
        Box::pin(self)
    }
}
async fn futures_join<'a>(it: impl Iterator<Item = Fut<'a>>) -> Vec<u16> {
    let mut fs: Vec<_> = it.map(|f| (f, None)).collect();
    std::future::poll_fn(|cx| {
        let mut done = true;
        for (f, r) in fs.iter_mut().filter(|x| x.1.is_none()) {
            match f.as_mut().poll(cx) {
                std::task::Poll::Ready(v) => *r = Some(v.0),
                std::task::Poll::Pending => done = false,
            }
        }
        if done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    fs.into_iter().filter_map(|x| x.1).collect()
}

#[sqlx::test]
async fn snapshot_ships_only_verified_domains_and_paid_features(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    assert!(
        t.snapshot().await.sites.is_empty(),
        "tên miền chưa xác minh không được phục vụ"
    );
    // Tổ chức khác thêm trùng tên miền: được phép cho tới khi có người xác minh.
    let dup = t.site(&w.r1_auth, &w.c1, "shop2.vn").await;
    let verify = |s: &Value| {
        format!(
            "/sites/{}/domains/{}/verify",
            s["id"].as_str().unwrap(),
            s["domains"][0]["id"].as_str().unwrap()
        )
    };
    let orig = t
        .ok("GET", &format!("/sites/{}", w.site2), &t.root, Value::Null)
        .await;
    assert_ne!(
        orig["domains"][0]["txt_value"], dup["domains"][0]["txt_value"],
        "mã TXT phải khác nhau giữa các tổ chức"
    );
    t.ok("POST", &verify(&orig), &t.root, json!({ "force": true }))
        .await;
    let s = t.snapshot().await;
    assert_eq!(s.sites.len(), 1);
    assert_eq!(
        (
            s.sites[0].rules.len(),
            s.sites[0].ip_entries.len(),
            s.sites[0].rate_limits.len()
        ),
        (1, 1, 1)
    );
    // Tên miền con của tên miền đã xác minh được duyệt ngay, chỉ trong cùng tổ chức.
    let sub = t
        .ok(
            "POST",
            &format!("/sites/{}/domains", w.site2),
            &t.root,
            json!({ "domain": "*.shop2.vn" }),
        )
        .await;
    assert!(sub["domains"][1]["verified_at"].is_string());
    let other = t.site(&w.c1_auth, &w.c1, "x.shop2.vn").await;
    assert!(other["domains"][0]["verified_at"].is_null());
    // Người xác minh sau lấy lại tên miền; nhật ký của bên mất không lộ ai đã lấy.
    t.ok("POST", &verify(&dup), &t.root, json!({ "force": true }))
        .await;
    let s = t.snapshot().await;
    let owner = |d: &str| {
        s.sites
            .iter()
            .find(|x| x.domains.iter().any(|y| y == d))
            .map(|x| x.org_id.to_string())
    };
    assert_eq!(owner("shop2.vn"), Some(w.c1.clone()));
    // Quy tắc cấp nền tảng áp dụng cho mọi website và đứng trước.
    t.ok("POST", "/rules", &t.root, json!({ "name": "toàn cục", "action": "block", "priority": 9999, "conditions": [{ "field": "path", "op": "starts_with", "values": ["/.git"] }] })).await;
    let s = t.snapshot().await;
    assert!(s.sites.iter().all(|x| x.rules[0].name == "toàn cục"));
    // Hạ gói tắt tính năng đã cấu hình.
    sqlx::query("UPDATE plans SET features = '{}' WHERE kind = 'client'")
        .execute(&t.app.db)
        .await
        .unwrap();
    let s = t.snapshot().await;
    assert!(s
        .sites
        .iter()
        .all(|x| x.rules.len() == 1 && x.rate_limits.is_empty()));
    t.ok(
        "PATCH",
        &format!("/organizations/{}", w.r1),
        &t.root,
        json!({ "status": "suspended" }),
    )
    .await;
    assert!(t
        .snapshot()
        .await
        .sites
        .iter()
        .filter(|x| x.org_id.to_string() == w.c1)
        .all(|x| x.suspended));
}

#[sqlx::test]
async fn telemetry_is_deduplicated_and_visible_only_to_owner(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let node = t
        .ok("POST", "/nodes", &t.root, json!({ "name": "hn-1" }))
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let site2: Uuid = w.site2.parse().unwrap();
    let now = chrono::Utc::now();
    let minute = chrono::DateTime::from_timestamp(now.timestamp() / 60 * 60, 0).unwrap();
    let ev = |i: i64, site| waf_types::Event {
        id: Uuid::now_v7(),
        site_id: site,
        ts: now - chrono::TimeDelta::seconds(i),
        client_ip: "203.0.113.9".parse().unwrap(),
        country: Some("VN".into()),
        method: "GET".into(),
        host: "shop2.vn".into(),
        uri: format!("/?q={i}"),
        user_agent: "x".into(),
        action: waf_types::EventAction::Blocked,
        category: "sqli".into(),
        rule_id: "sqli.test".into(),
        confidence: 99,
        location: "query".into(),
        evidence: "1' or 1=1".into(),
    };
    let batch = waf_types::TelemetryBatch {
        batch_id: Uuid::new_v4(),
        gateway_version: "1.0".into(),
        config_version: 1,
        dropped_events: 0,
        events: (0..5)
            .map(|i| ev(i, site2))
            .chain([ev(9, Uuid::new_v4())])
            .collect(),
        stats: vec![waf_types::MinuteStat {
            site_id: site2,
            minute,
            requests: 10,
            blocked: 5,
            latency_ms_sum: 100,
            ..Default::default()
        }],
    };
    for (tok, want) in [(node.as_str(), 204), (node.as_str(), 204), ("sai", 401)] {
        let q = Request::post("/internal/v1/telemetry")
            .header("authorization", format!("Bearer {tok}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&batch).unwrap()))
            .unwrap();
        assert_eq!(t.r.clone().oneshot(q).await.unwrap().status(), want);
    }
    let o = t.ok("GET", "/stats/overview", &t.root, Value::Null).await;
    assert_eq!(
        (
            &o["totals"]["requests"],
            &o["totals"]["blocked"],
            &o["totals"]["avg_latency_ms"]
        ),
        (&json!(10), &json!(5), &json!(10.0))
    );
    assert_eq!(o["series"].as_array().unwrap().len(), 48);
    assert_eq!(
        o["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["requests"].as_i64().unwrap())
            .sum::<i64>(),
        10
    );
    assert_eq!(
        (
            &o["ips"][0]["key"],
            &o["ips"][0]["label"],
            &o["sites"][0]["label"]
        ),
        (&json!("203.0.113.9"), &json!("VN"), &json!("shop2.vn"))
    );
    assert_eq!(
        t.ok("GET", "/stats/overview", &w.c1_auth, Value::Null)
            .await["totals"]["requests"],
        0
    );
    // Phân trang con trỏ không trùng, không sót.
    let (mut seen, mut cur) = (vec![], String::new());
    loop {
        let v = t
            .ok(
                "GET",
                &format!("/events?limit=2&ip=203.0.113.0/24&category=sqli{cur}"),
                &t.root,
                Value::Null,
            )
            .await;
        seen.extend(
            v["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["uri"].as_str().unwrap().to_owned()),
        );
        match v["next_cursor"].as_str() {
            Some(c) => cur = format!("&cursor={c}"),
            None => break,
        }
    }
    assert_eq!(seen, ["/?q=0", "/?q=1", "/?q=2", "/?q=3", "/?q=4"]);
    assert_eq!(
        t.ok("GET", "/events", &w.c1_auth, Value::Null).await["data"],
        json!([])
    );
    let id = batch.events[0].id;
    assert_eq!(
        t.status("GET", &format!("/events/{id}"), &w.c1_auth, Value::Null)
            .await,
        404
    );
    assert_eq!(
        t.ok("GET", &format!("/events?q={id}"), &t.root, Value::Null)
            .await["data"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    crate::jobs::clean(&t.app).await.unwrap();
    crate::jobs::check(&t.app).await.unwrap();
}

#[sqlx::test]
async fn certificates_validate_and_hide_keys(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let mk = || rcgen::generate_simple_self_signed(vec!["shop1.vn".to_owned()]).unwrap();
    let (a, b) = (mk(), mk());
    let key = a.signing_key.serialize_pem();
    assert_eq!(
        t.status(
            "POST",
            "/certificates",
            &w.c1_auth,
            json!({ "cert_pem": a.cert.pem(), "key_pem": b.signing_key.serialize_pem() })
        )
        .await,
        422
    );
    assert_eq!(
        t.status(
            "POST",
            "/certificates",
            &w.c1_auth,
            json!({ "cert_pem": "x", "key_pem": key })
        )
        .await,
        422
    );
    let c = t
        .ok(
            "POST",
            "/certificates",
            &w.c1_auth,
            json!({ "cert_pem": a.cert.pem(), "key_pem": key }),
        )
        .await;
    assert_eq!(c["domains"], json!(["shop1.vn"]));
    assert!(!t
        .ok("GET", "/certificates", &w.c1_auth, Value::Null)
        .await
        .to_string()
        .contains("PRIVATE"));
    let raw: String = sqlx::query_scalar("SELECT key_sealed FROM certificates")
        .fetch_one(&t.app.db)
        .await
        .unwrap();
    assert!(!raw.contains("PRIVATE"));
    assert!(
        t.snapshot().await.certs.is_empty(),
        "chưa xác minh tên miền thì chưa gắn chứng chỉ"
    );
    let s = t.ok("GET", "/sites", &w.c1_auth, Value::Null).await["data"][0].clone();
    t.ok(
        "POST",
        &format!(
            "/sites/{}/domains/{}/verify",
            s["id"].as_str().unwrap(),
            s["domains"][0]["id"].as_str().unwrap()
        ),
        &t.root,
        json!({ "force": true }),
    )
    .await;
    assert_eq!(t.snapshot().await.certs[0].key_pem, key);
}

/// Gửi telemetry một sự kiện và số liệu cho website.
async fn feed_event(t: &T, site: Uuid, category: &str, uri: &str, location: &str) -> Uuid {
    let node = t
        .ok(
            "POST",
            "/nodes",
            &t.root,
            json!({ "name": Uuid::new_v4().to_string() }),
        )
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let id = Uuid::new_v4();
    let minute = chrono::Utc::now();
    let b = waf_types::TelemetryBatch {
        batch_id: Uuid::new_v4(),
        events: vec![waf_types::Event {
            id,
            site_id: site,
            ts: minute,
            client_ip: "1.10.16.9".parse().unwrap(),
            country: None,
            method: "GET".into(),
            host: "shop.vn".into(),
            uri: uri.into(),
            user_agent: "=cmd|' /C calc'!A0".into(),
            action: waf_types::EventAction::Blocked,
            category: category.into(),
            rule_id: "R".into(),
            confidence: 90,
            location: location.into(),
            evidence: "x".into(),
        }],
        stats: vec![waf_types::MinuteStat {
            site_id: site,
            minute,
            requests: 100,
            blocked: 7,
            status_5xx: 60,
            ..Default::default()
        }],
        ..Default::default()
    };
    let q = Request::post("/internal/v1/telemetry")
        .header("authorization", format!("Bearer {node}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&b).unwrap()))
        .unwrap();
    assert_eq!(t.r.clone().oneshot(q).await.unwrap().status(), 204);
    id
}

async fn text(t: &T, path: &str, auth: &str) -> String {
    let r = t.raw("GET", path, auth, None).await;
    assert_eq!(r.status(), 200, "{path}");
    assert!(r.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/csv"));
    let b = r.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(b.to_vec()).unwrap()
}

#[sqlx::test]
async fn false_positives_exports_and_usage(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let site2: Uuid = w.site2.parse().unwrap();
    let ev = feed_event(&t, site2, "xss", "/b%C3%A0i/1?nd=x", "query:nd").await;
    let geo = feed_event(&t, site2, "geo", "/", "").await;
    let ex = format!("/events/{ev}/exception");
    assert_eq!(t.status("POST", &ex, &w.c1_auth, json!({})).await, 404);
    let e = t
        .ok("POST", &ex, &t.root, json!({ "note": "trình soạn thảo" }))
        .await;
    assert_eq!(
        (&e["path"], &e["category"], &e["location"]),
        (&json!("/bài/1"), &json!("xss"), &json!("query:nd"))
    );
    assert_eq!(t.status("POST", &ex, &t.root, json!({})).await, 409);
    assert_eq!(
        t.status("POST", &ex, &t.root, json!({ "path": "không-gạch" }))
            .await,
        422
    );
    assert_eq!(
        t.status(
            "POST",
            &format!("/events/{geo}/exception"),
            &t.root,
            json!({})
        )
        .await,
        422
    );
    let s = t
        .ok("GET", &format!("/sites/{site2}"), &t.root, Value::Null)
        .await;
    assert_eq!(s["policy"]["exclusions"].as_array().unwrap().len(), 1);

    // Hồ sơ IP chỉ gồm dữ liệu trong phạm vi.
    let r = t.ok("GET", "/ips/1.10.16.9", &t.root, Value::Null).await;
    assert_eq!(
        (&r["events"], &r["sites"][0]["key"]),
        (&json!(2), &json!("shop2.vn"))
    );
    let r = t.ok("GET", "/ips/1.10.16.9", &w.c1_auth, Value::Null).await;
    assert_eq!((&r["events"], &r["sites"]), (&json!(0), &json!([])));
    let r = t
        .ok("GET", "/ips/203.0.113.5", &w.c1_auth, Value::Null)
        .await;
    assert_eq!(
        r["entries"].as_array().unwrap().len(),
        1,
        "chỉ mục của mình"
    );

    let csv = text(&t, "/events/export?category=xss", &t.root).await;
    assert_eq!(csv.lines().count(), 2);
    assert!(csv.starts_with('\u{FEFF}') && csv.contains("\"'=cmd|"));
    assert_eq!(
        text(&t, "/events/export", &w.c1_auth).await.lines().count(),
        1
    );

    // Báo cáo: đại lý chỉ thấy khách của mình, số liệu còn nguyên sau khi xoá website.
    t.ok("DELETE", &format!("/sites/{site2}"), &t.root, Value::Null)
        .await;
    let u = t.ok("GET", "/reports/usage", &t.root, Value::Null).await;
    let row = u["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["org_id"] == json!(w.c2))
        .unwrap();
    assert_eq!(
        (&row["requests"], &row["blocked"], &row["parent_name"]),
        (&json!(200), &json!(14), &json!("Đại lý 2"))
    );
    let u = t
        .ok("GET", "/reports/usage", &w.r1_auth, Value::Null)
        .await
        .to_string();
    assert!(u.contains(&w.c1) && !u.contains(&w.c2) && !u.contains("Đại lý 2"));
    let u = t.ok("GET", "/reports/usage", &w.c1_auth, Value::Null).await;
    assert_eq!(u["data"].as_array().unwrap().len(), 1);
    assert!(text(&t, "/reports/usage/export", &t.root)
        .await
        .contains("\"200\""));
    let old = t
        .ok("GET", "/reports/usage?month=2020-01", &t.root, Value::Null)
        .await;
    assert!(old["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["requests"] == 0));
    assert_eq!(
        t.status("GET", "/reports/usage?month=2020-13", &t.root, Value::Null)
            .await,
        422
    );
}

#[sqlx::test]
async fn templates_respect_quota_and_do_not_duplicate(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let s = t.ok("GET", "/sites", &w.c1_auth, Value::Null).await["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let go = |k: &str| format!("/sites/{s}/templates/{k}");
    // Gói cho 2 quy tắc, đã có 1: bộ WordPress (3) không vừa và không được để lại dấu vết.
    assert_eq!(
        t.status("POST", &go("wordpress"), &w.c1_auth, json!({}))
            .await,
        402
    );
    let n = |v: Value| v.as_array().unwrap().len();
    let limits = format!("/sites/{s}/rate-limits");
    assert_eq!(n(t.ok("GET", &limits, &w.c1_auth, Value::Null).await), 1);
    let r = t.ok("POST", &go("api"), &w.c1_auth, json!({})).await;
    assert_eq!((&r["rules"], &r["rate_limits"]), (&json!(1), &json!(1)));
    let r = t.ok("POST", &go("api"), &w.c1_auth, json!({})).await;
    assert_eq!((&r["rules"], &r["skipped"]), (&json!(0), &json!(2)));
    assert_eq!(
        t.status("POST", &go("khong-co"), &w.c1_auth, json!({}))
            .await,
        404
    );
    assert_eq!(
        t.status(
            "POST",
            &format!("/sites/{}/templates/api", w.site2),
            &w.c1_auth,
            json!({})
        )
        .await,
        404
    );
}

#[sqlx::test]
async fn new_policy_features_follow_plan(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let s = t.ok("GET", "/sites", &w.c1_auth, Value::Null).await["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/sites/{s}");
    for p in [
        json!({ "threat_intel": true }),
        json!({ "bots": { "ai_crawlers": "block" } }),
        json!({ "bots": { "verify_search_bots": true } }),
    ] {
        assert_eq!(
            t.status("PATCH", &path, &w.c1_auth, json!({ "policy": p }))
                .await,
            402,
            "{p}"
        );
    }
    // Bảo trì, trang chặn và ngoại lệ có trong mọi gói.
    t.ok("PATCH", &path, &w.c1_auth, json!({ "policy": { "maintenance": { "enabled": true, "message": "x" }, "block_page": { "title": "Dừng" } } })).await;
    assert_eq!(
        t.status(
            "PATCH",
            &path,
            &w.c1_auth,
            json!({ "policy": { "exclusions": [{ "path": "/*" }] } })
        )
        .await,
        422
    );

    // Nguồn IP xấu chỉ dành cho nền tảng và chỉ gửi xuống gateway khi có website dùng.
    let f = json!({ "name": "DROP", "url": "https://example.com/drop.txt" });
    assert_eq!(
        t.status("POST", "/threat-feeds", &w.r1_auth, f.clone())
            .await,
        403
    );
    assert_eq!(
        t.status(
            "POST",
            "/threat-feeds",
            &t.root,
            json!({ "name": "x", "url": "https://10.0.0.1/a" })
        )
        .await,
        422
    );
    t.ok("POST", "/threat-feeds", &t.root, f.clone()).await;
    assert_eq!(t.status("POST", "/threat-feeds", &t.root, f).await, 409);
    sqlx::query("UPDATE threat_feeds SET nets = '{1.10.16.0/20}'")
        .execute(&t.app.db)
        .await
        .unwrap();
    assert!(t.snapshot().await.threat_nets.is_empty());
    let org = t.ok("GET", "/auth/me", &t.root, Value::Null).await["org_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let own = t.site(&t.root, &org, "nen-tang.vn").await;
    let id = own["id"].as_str().unwrap();
    t.ok(
        "PATCH",
        &format!("/sites/{id}"),
        &t.root,
        json!({ "policy": { "threat_intel": true } }),
    )
    .await;
    let d = own["domains"][0]["id"].as_str().unwrap();
    t.ok(
        "POST",
        &format!("/sites/{id}/domains/{d}/verify"),
        &t.root,
        json!({ "force": true }),
    )
    .await;
    assert_eq!(t.snapshot().await.threat_nets.len(), 1);
    let r = t.ok("GET", "/ips/1.10.17.1", &t.root, Value::Null).await;
    assert_eq!(r["threat_feeds"], json!(["DROP"]));
}

#[sqlx::test]
async fn alert_channels_are_validated(db: PgPool) {
    let t = setup(db).await;
    let w = two(&t).await;
    let h = |kind: &str, url: &str, target: &str| json!({ "name": "k", "kind": kind, "url": url, "target": target, "topics": ["attack_spike", "origin_errors"] });
    let tg = "https://api.telegram.org/bot1:x/sendMessage";
    for (b, want) in [
        (h("telegram", tg, "-100123"), 201),
        (h("telegram", tg, "@kenh"), 201),
        (h("telegram", tg, "abc"), 422),
        (
            h(
                "telegram",
                "https://api.telegram.org/bot1:x/deleteWebhook",
                "1",
            ),
            422,
        ),
        (h("slack", "https://hooks.slack.com/services/x", ""), 201),
        (h("discord", "http://discord.com/api/webhooks/x", ""), 422),
        (h("sms", tg, ""), 422),
        (h("email", "", "c1@x.vn"), 422),
    ] {
        assert_eq!(
            t.status("POST", "/webhooks", &w.c1_auth, b.clone()).await,
            want,
            "{b}"
        );
    }
    let logs = t
        .ok("GET", "/audit-logs?q=webhook", &w.c1_auth, Value::Null)
        .await
        .to_string();
    assert!(
        !logs.contains("api.telegram.org"),
        "token không được nằm trong nhật ký"
    );
    let org: Uuid = w.c1.parse().unwrap();
    assert!(crate::webhook::is_member(&t.app, org, "C1@x.vn")
        .await
        .unwrap());
    assert!(!crate::webhook::is_member(&t.app, org, "c2@x.vn")
        .await
        .unwrap());
}
