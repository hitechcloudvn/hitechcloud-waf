//! Data plane: reverse proxy kiểm tra mọi request rồi chuyển tới máy chủ gốc.

mod bots;
mod challenge;
mod control;
mod geo;
mod limiter;
mod pages;
mod proxy;
mod runtime;
mod telemetry;
mod threat;
mod tls;
mod upstream;

use anyhow::{Context, Result};
use clap::Parser;
use pingora::{
    listeners::tls::TlsSettings,
    proxy::http_proxy_service,
    server::{configuration::ServerConf, Server},
    services::background::background_service,
};
use std::{path::PathBuf, sync::Arc};

#[derive(Parser, Debug, Clone)]
#[command(version, about = "HiTechCloud WAF gateway")]
pub struct Args {
    /// Địa chỉ control plane, ví dụ https://waf.hitechcloud.vn
    #[arg(long, env = "WAF_CONTROL_URL")]
    control_url: String,
    /// Token của node, tạo trong giao diện quản trị.
    #[arg(long, env = "WAF_NODE_TOKEN", hide_env_values = true)]
    node_token: String,
    #[arg(long, env = "WAF_HTTP_LISTEN", default_value = "0.0.0.0:80")]
    http_listen: String,
    /// Để trống để tắt HTTPS.
    #[arg(long, env = "WAF_HTTPS_LISTEN", default_value = "0.0.0.0:443")]
    https_listen: String,
    /// Bản sao cấu hình đã mã hoá, giúp khởi động khi control plane ngừng hoạt động.
    #[arg(
        long,
        env = "WAF_CACHE_FILE",
        default_value = "/var/lib/hitechcloud-waf/snapshot.bin"
    )]
    cache_file: PathBuf,
    /// Cơ sở dữ liệu quốc gia định dạng MaxMind (.mmdb), tuỳ chọn.
    #[arg(long, env = "WAF_GEOIP_DB")]
    geoip_db: Option<PathBuf>,
    /// Máy chủ DNS dùng để xác minh bot tìm kiếm, ví dụ 1.1.1.1:53. Mặc định theo hệ thống.
    #[arg(long, env = "WAF_DNS_SERVER")]
    dns_server: Option<std::net::SocketAddr>,
    #[arg(long, env = "WAF_THREADS")]
    threads: Option<usize>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,pingora_proxy=error,pingora_core=warn".into()),
        )
        .init();
    let args = Args::parse();
    let threads = args
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get()));

    let geo = geo::Geo::open(args.geoip_db.as_deref())?;
    let telemetry = Arc::new(telemetry::Telemetry::new());
    let state = Arc::new(runtime::State::new(
        geo,
        telemetry.clone(),
        bots::Bots::new(args.dns_server),
    ));
    let control = control::Control::new(&args, state.clone(), telemetry)?;
    control.load_cache();

    let conf = ServerConf {
        threads,
        grace_period_seconds: Some(5),
        graceful_shutdown_timeout_seconds: Some(20),
        ..Default::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    let mut svc = http_proxy_service(&server.configuration, proxy::Waf::new(state.clone()));
    svc.add_tcp(&args.http_listen);
    if !args.https_listen.is_empty() {
        let mut tls = TlsSettings::with_callbacks(Box::new(tls::SniResolver(state)))
            .context("khởi tạo TLS")?;
        tls.enable_h2();
        svc.add_tls_with_settings(&args.https_listen, None, tls);
    }
    server.add_service(svc);
    server.add_service(background_service("control", control));
    tracing::info!(http = %args.http_listen, https = %args.https_listen, threads, "gateway khởi động");
    server.run_forever();
}
