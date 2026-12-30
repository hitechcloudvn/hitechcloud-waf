//! Vỏ ứng dụng: chứa giao diện web, giữ phiên đăng nhập trong kho bảo mật của hệ điều hành
//! và gọi API thay cho giao diện. JavaScript không đọc được token.

mod store;

use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_notification::{NotificationExt, PermissionState};
use tauri_plugin_opener::OpenerExt;
use url::{Host, Url};

/// Máy chủ điền sẵn khi đóng gói bản riêng: `HWAF_DEFAULT_SERVER=https://waf.example.vn`.
const DEFAULT_SERVER: Option<&str> = option_env!("HWAF_DEFAULT_SERVER");
const COOKIE: &str = "hwaf_session";
const MAX_REPLY: usize = 20 << 20;

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Session {
    /// Ví dụ `https://waf.example.vn`, không có dấu `/` cuối.
    server: Option<String>,
    token: Option<String>,
}

struct Shell {
    http: reqwest::Client,
    session: Mutex<Session>,
}

impl Shell {
    fn get(&self) -> Session {
        self.session.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn set(&self, app: &AppHandle, s: Session) {
        store::save(app, &s);
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = s;
    }
}

#[derive(Serialize)]
struct Reply {
    status: u16,
    body: String,
}

/// Chuẩn hoá địa chỉ người dùng gõ. Chỉ cho phép HTTP với máy cục bộ để token không đi qua mạng dạng rõ.
fn parse_server(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    let full = if raw.contains("://") { raw.to_owned() } else { format!("https://{raw}") };
    let u = Url::parse(&full).map_err(|_| "Địa chỉ không hợp lệ")?;
    let local = match u.host() {
        Some(Host::Domain(d)) => d == "localhost",
        Some(Host::Ipv4(i)) => i.is_loopback(),
        Some(Host::Ipv6(i)) => i.is_loopback(),
        None => return Err("Địa chỉ không hợp lệ".into()),
    };
    if u.scheme() != "https" && !(u.scheme() == "http" && local) {
        return Err("Máy chủ phải dùng https".into());
    }
    Ok(u.origin().ascii_serialization())
}

/// Đường dẫn API hợp lệ: không thể thoát khỏi `/api/v1` hoặc đổi máy chủ.
fn api_url(server: &str, path: &str) -> Result<Url, String> {
    let base = Url::parse(server).map_err(|e| e.to_string())?;
    let u = Url::parse(&format!("{server}/api/v1{path}")).map_err(|_| "Đường dẫn không hợp lệ")?;
    if !path.starts_with('/') || u.origin() != base.origin() || !u.path().starts_with("/api/v1/") {
        return Err("Đường dẫn không hợp lệ".into());
    }
    Ok(u)
}

/// Token phiên trong `Set-Cookie`: `Some("")` nghĩa là máy chủ đã xoá phiên.
fn cookie_token(h: &reqwest::header::HeaderMap) -> Option<String> {
    h.get_all(reqwest::header::SET_COOKIE).iter().find_map(|v| {
        let (name, value) = v.to_str().ok()?.split(';').next()?.split_once('=')?;
        (name.trim() == COOKIE).then(|| value.trim().to_owned())
    })
}

async fn read(mut r: reqwest::Response) -> Result<String, String> {
    let mut out = Vec::new();
    while let Some(c) = r.chunk().await.map_err(|_| "Mất kết nối khi đang tải dữ liệu")? {
        out.extend_from_slice(&c);
        if out.len() > MAX_REPLY {
            return Err("Phản hồi quá lớn".into());
        }
    }
    String::from_utf8(out).map_err(|_| "Phản hồi không hợp lệ".into())
}

#[tauri::command]
fn server(shell: State<'_, Shell>) -> Option<String> {
    shell.get().server
}

#[tauri::command]
async fn connect(app: AppHandle, shell: State<'_, Shell>, url: String) -> Result<String, String> {
    let server = parse_server(&url)?;
    let r = shell
        .http
        .get(api_url(&server, "/branding")?)
        .send()
        .await
        .map_err(|_| "Không kết nối được. Kiểm tra lại địa chỉ và mạng.")?;
    let ok = r.status().is_success();
    let known = read(r).await.ok().and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
    if !ok || known.is_none_or(|v| !v["name"].is_string()) {
        return Err("Địa chỉ này không phải trang quản trị HiTechCloud WAF".into());
    }
    shell.set(&app, Session { server: Some(server.clone()), token: None });
    Ok(server)
}

#[tauri::command]
fn forget(app: AppHandle, shell: State<'_, Shell>) {
    shell.set(&app, Session::default());
}

#[tauri::command]
async fn request(app: AppHandle, shell: State<'_, Shell>, method: String, path: String, body: Option<String>) -> Result<Reply, String> {
    let s = shell.get();
    let server = s.server.clone().ok_or("Chưa chọn máy chủ")?;
    let method = match method.as_str() {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "PATCH" => reqwest::Method::PATCH,
        "DELETE" => reqwest::Method::DELETE,
        _ => return Err("Phương thức không hợp lệ".into()),
    };
    let mut q = shell.http.request(method, api_url(&server, &path)?).header("x-requested-with", "app");
    if let Some(t) = &s.token {
        q = q.header("cookie", format!("{COOKIE}={t}"));
    }
    if let Some(b) = body {
        q = q.header("content-type", "application/json").body(b);
    }
    let r = q.send().await.map_err(|_| "Không kết nối được máy chủ")?;
    let status = r.status().as_u16();
    if let Some(t) = cookie_token(r.headers()) {
        // Người dùng có thể đã đổi máy chủ trong lúc chờ: không ghi đè lựa chọn mới.
        if shell.get().server.as_deref() == Some(&server) {
            shell.set(&app, Session { server: Some(server), token: Some(t).filter(|t| !t.is_empty()) });
        }
    }
    Ok(Reply { status, body: read(r).await? })
}

#[tauri::command]
fn open(app: AppHandle, shell: State<'_, Shell>, url: String) -> Result<(), String> {
    let u = match url.strip_prefix('/') {
        Some(p) => Url::parse(&format!("{}/{p}", shell.get().server.ok_or("Chưa chọn máy chủ")?)),
        None => Url::parse(&url),
    }
    .map_err(|_| "Liên kết không hợp lệ")?;
    if !matches!(u.scheme(), "https" | "http" | "mailto") {
        return Err("Liên kết không hợp lệ".into());
    }
    app.opener().open_url(u.as_str(), None::<&str>).map_err(|e| e.to_string())
}

#[tauri::command]
async fn notify(app: AppHandle, title: String, body: String) -> Result<(), String> {
    let n = app.notification();
    let mut p = n.permission_state().map_err(|e| e.to_string())?;
    if matches!(p, PermissionState::Prompt | PermissionState::PromptWithRationale) {
        p = n.request_permission().map_err(|e| e.to_string())?;
    }
    if p != PermissionState::Granted {
        return Err("Thiết bị đang tắt thông báo của ứng dụng này".into());
    }
    let clip = |s: String| s.chars().take(300).collect::<String>();
    n.builder().title(clip(title)).body(clip(body)).show().map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut b = tauri::Builder::default();
    #[cfg(desktop)]
    {
        b = b
            .plugin(tauri_plugin_single_instance::init(|app, _, _| {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.unminimize();
                    let _ = w.set_focus();
                }
            }))
            .plugin(tauri_plugin_window_state::Builder::default().build());
    }
    b = b.plugin(tauri_plugin_opener::init()).plugin(tauri_plugin_notification::init());
    b.setup(|app| {
        let mut s = store::load(app.handle());
        if s.server.is_none() {
            s.server = DEFAULT_SERVER.and_then(|d| parse_server(d).ok());
        }
        let http = reqwest::Client::builder()
            .user_agent(format!("HiTechCloud-WAF-App/{} ({})", env!("CARGO_PKG_VERSION"), std::env::consts::OS))
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        app.manage(Shell { http, session: Mutex::new(s) });
        Ok(())
    })
    .invoke_handler(tauri::generate_handler![server, connect, forget, request, notify, open])
    .run(tauri::generate_context!())
    .expect("không khởi động được ứng dụng");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_address() {
        assert_eq!(parse_server(" waf.example.vn/ ").unwrap(), "https://waf.example.vn");
        assert_eq!(parse_server("https://waf.example.vn:8443/login?x=1").unwrap(), "https://waf.example.vn:8443");
        assert_eq!(parse_server("http://127.0.0.1:8080").unwrap(), "http://127.0.0.1:8080");
        for bad in ["http://waf.example.vn", "ftp://a.vn", "", "https://", "javascript:alert(1)", "file:///etc/passwd"] {
            assert!(parse_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn api_path_stays_inside() {
        let s = "https://waf.example.vn";
        assert_eq!(api_url(s, "/sites?page=2").unwrap().as_str(), "https://waf.example.vn/api/v1/sites?page=2");
        for bad in ["/../../internal/v1/snapshot", "/%2e%2e/%2e%2e/x", "@evil.vn/", ".evil.vn/x", "sites", ""] {
            assert!(api_url(s, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_session_cookie() {
        let mut h = reqwest::header::HeaderMap::new();
        assert_eq!(cookie_token(&h), None);
        h.append("set-cookie", "other=1; Path=/".parse().unwrap());
        h.append("set-cookie", "hwaf_session=abc; Path=/; HttpOnly".parse().unwrap());
        assert_eq!(cookie_token(&h).as_deref(), Some("abc"));
    }
}
