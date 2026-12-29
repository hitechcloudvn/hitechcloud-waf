use anyhow::Context;
use clap::Parser;
use dashmap::DashMap;
use sqlx::PgPool;
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use waf_types::crypto::SecretBox;

#[derive(Parser, Debug, Clone)]
#[command(version, about = "HiTechCloud WAF control plane")]
pub struct Config {
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: String,
    #[arg(long, env = "WAF_API_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: String,
    /// Bí mật gốc, tối thiểu 32 ký tự. Mất giá trị này là mất khoá riêng TLS và 2FA đã lưu.
    #[arg(long, env = "WAF_SECRET_KEY", hide_env_values = true)]
    pub secret_key: String,
    /// Địa chỉ công khai của giao diện quản trị.
    #[arg(long, env = "WAF_PUBLIC_URL", default_value = "http://localhost:8080")]
    pub public_url: String,
    /// Địa chỉ gateway mà khách hàng trỏ DNS về (tên CNAME hoặc IP), cách nhau bằng dấu phẩy.
    #[arg(long, env = "WAF_EDGE_TARGETS", value_delimiter = ',')]
    pub edge_targets: Vec<String>,
    /// Thư mục giao diện web đã build.
    #[arg(long, env = "WAF_WEB_DIR", default_value = "web/dist")]
    pub web_dir: PathBuf,
    /// Tin header X-Forwarded-For từ reverse proxy phía trước.
    #[arg(long, env = "WAF_TRUST_PROXY", default_value_t = false, action = clap::ArgAction::Set)]
    pub trust_proxy: bool,
    /// Email quản trị viên đầu tiên, chỉ dùng khi cơ sở dữ liệu còn trống.
    #[arg(long, env = "WAF_ADMIN_EMAIL")]
    pub admin_email: Option<String>,
    #[arg(
        long,
        env = "WAF_ACME_DIRECTORY",
        default_value = "https://acme-v02.api.letsencrypt.org/directory"
    )]
    pub acme_directory: String,
    /// Chứng chỉ gốc PEM của máy chủ ACME nội bộ (dùng khi kiểm thử với Pebble).
    #[arg(long, env = "WAF_ACME_ROOT")]
    pub acme_root: Option<PathBuf>,
    /// Cho phép webhook gọi tới địa chỉ nội bộ. Chỉ bật khi kiểm thử.
    #[arg(long, env = "WAF_ALLOW_PRIVATE_WEBHOOKS", default_value_t = false, action = clap::ArgAction::Set)]
    pub allow_private_webhooks: bool,
    /// Proxy HTTP cho webhook và nguồn IP khi máy chủ không ra Internet trực tiếp.
    #[arg(long, env = "WAF_OUTBOUND_PROXY", hide_env_values = true)]
    pub outbound_proxy: Option<String>,
    /// Máy chủ thư cho cảnh báo email, ví dụ smtps://tai-khoan:mat-khau@smtp.example.vn:465.
    #[arg(long, env = "WAF_SMTP_URL", hide_env_values = true)]
    pub smtp_url: Option<String>,
    /// Người gửi, ví dụ `HiTechCloud WAF <waf@example.vn>`.
    #[arg(long, env = "WAF_SMTP_FROM")]
    pub smtp_from: Option<String>,
}

type Smtp = lettre::AsyncSmtpTransport<lettre::Tokio1Executor>;

/// Bộ đếm đăng nhập sai trong bộ nhớ.
#[derive(Default)]
pub struct Attempts(DashMap<String, (Instant, u32)>);

const ATTEMPT_WINDOW: Duration = Duration::from_secs(900);

impl Attempts {
    pub fn blocked(&self, key: &str, max: u32) -> bool {
        self.0
            .get(key)
            .is_some_and(|e| e.0.elapsed() < ATTEMPT_WINDOW && e.1 >= max)
    }

    pub fn fail(&self, key: &str) {
        if self.0.len() > 100_000 {
            self.0.retain(|_, e| e.0.elapsed() < ATTEMPT_WINDOW);
        }
        let mut e = self.0.entry(key.to_owned()).or_insert((Instant::now(), 0));
        if e.0.elapsed() >= ATTEMPT_WINDOW {
            *e = (Instant::now(), 0);
        }
        e.1 += 1;
    }

    pub fn clear(&self, key: &str) {
        self.0.remove(key);
    }
}

pub struct Inner {
    pub db: PgPool,
    pub cfg: Config,
    pub tls_box: SecretBox,
    pub totp_box: SecretBox,
    pub hook_box: SecretBox,
    pub attempts: Attempts,
    pub snapshots: crate::snapshot::Snapshots,
    pub smtp: Option<Smtp>,
}

#[derive(Clone)]
pub struct App(Arc<Inner>);

impl std::ops::Deref for App {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl App {
    pub fn new(cfg: Config, db: PgPool) -> anyhow::Result<Self> {
        anyhow::ensure!(
            cfg.secret_key.len() >= 32,
            "WAF_SECRET_KEY cần tối thiểu 32 ký tự ngẫu nhiên"
        );
        let smtp = match cfg.smtp_url.as_deref().filter(|u| !u.is_empty()) {
            Some(u) => {
                anyhow::ensure!(
                    cfg.smtp_from.is_some(),
                    "WAF_SMTP_URL cần kèm WAF_SMTP_FROM"
                );
                Some(Smtp::from_url(u).context("WAF_SMTP_URL")?.build())
            }
            None => None,
        };
        let b = |c| SecretBox::derive(&cfg.secret_key, c);
        Ok(Self(Arc::new(Inner {
            tls_box: b("tls-key"),
            totp_box: b("totp"),
            hook_box: b("webhook"),
            attempts: Default::default(),
            snapshots: Default::default(),
            smtp,
            db,
            cfg,
        })))
    }

    pub fn secure_cookies(&self) -> bool {
        self.cfg.public_url.starts_with("https://")
    }
}
