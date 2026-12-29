//! Lưu phiên đăng nhập.
//!
//! macOS và iOS dùng Keychain, Windows dùng Credential Manager, Linux dùng Secret Service.
//! Android không có kho tương đương truy cập được từ Rust nên dùng tệp trong vùng riêng của
//! ứng dụng: ứng dụng khác không đọc được, và bản cài đặt đã tắt sao lưu.

use crate::Session;
use tauri::AppHandle;

#[cfg(not(target_os = "android"))]
fn entry() -> Option<keyring::Entry> {
    keyring::Entry::new("vn.hitechcloud.waf", "session").ok()
}

#[cfg(not(target_os = "android"))]
pub fn load(_: &AppHandle) -> Session {
    entry()
        .and_then(|e| e.get_password().ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Nếu kho bảo mật không dùng được thì phiên chỉ tồn tại tới khi đóng ứng dụng; không ghi token ra tệp thường.
#[cfg(not(target_os = "android"))]
pub fn save(_: &AppHandle, s: &Session) {
    let Some(e) = entry() else { return };
    let r = match serde_json::to_string(s) {
        Ok(j) if s.server.is_some() => e.set_password(&j),
        _ => e.delete_credential(),
    };
    if let Err(e) = r {
        eprintln!("không lưu được phiên vào kho bảo mật: {e}");
    }
}

#[cfg(target_os = "android")]
fn file(app: &AppHandle) -> Option<std::path::PathBuf> {
    use tauri::Manager;
    app.path().app_data_dir().ok().map(|d| d.join("session.json"))
}

#[cfg(target_os = "android")]
pub fn load(app: &AppHandle) -> Session {
    file(app)
        .and_then(|f| std::fs::read(f).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

#[cfg(target_os = "android")]
pub fn save(app: &AppHandle, s: &Session) {
    let Some(f) = file(app) else { return };
    if let Some(d) = f.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = match serde_json::to_vec(s) {
        Ok(j) if s.server.is_some() => std::fs::write(f, j),
        _ => std::fs::remove_file(f),
    };
}
