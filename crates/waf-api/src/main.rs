//! Control plane: REST API đa tenant, giao diện web và API nội bộ cho gateway.

mod acme;
mod auth;
mod error;
mod feeds;
mod internal;
mod jobs;
mod perm;
mod routes;
mod snapshot;
mod state;
#[cfg(test)]
mod tests;
mod webhook;

use anyhow::{Context, Result};
use axum::{
    http::{header, HeaderValue, Method, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use clap::Parser;
use sqlx::postgres::PgPoolOptions;
use state::{App, Config};
use std::net::SocketAddr;
use tower_http::{
    compression::CompressionLayer,
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};
use utoipa::{
    openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme},
    Modify, OpenApi,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_swagger_ui::SwaggerUi;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "HiTechCloud WAF API",
        version = "1.0.0",
        description = "API quản trị WAF đa tenant.\n\n**Xác thực**: gửi khoá API qua `Authorization: Bearer hwaf_...`, hoặc dùng cookie phiên của giao diện web (khi đó mọi yêu cầu ghi cần thêm header `X-Requested-With`).\n\n**Phạm vi**: nền tảng thấy mọi tổ chức, đại lý thấy mình và khách hàng của mình, khách hàng chỉ thấy mình. Dữ liệu ngoài phạm vi luôn trả về 404.\n\n**Tệp CSV**: các đường dẫn `/export` trả về UTF-8 có BOM để mở thẳng bằng Excel.\n\n**Lỗi**: theo RFC 9457 `application/problem+json`, trường `code` ổn định để lập trình.",
    ),
    servers((url = "/api/v1")),
    security(("api_key" = []), ("session" = [])),
    modifiers(&Security)
)]
struct ApiDoc;

struct Security;

impl Modify for Security {
    fn modify(&self, o: &mut utoipa::openapi::OpenApi) {
        let c = o.components.get_or_insert_with(Default::default);
        c.add_security_scheme(
            "api_key",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
        );
        c.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(auth::COOKIE))),
        );
    }
}

fn api() -> (Router<App>, utoipa::openapi::OpenApi) {
    use routes::*;
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(auth::router())
        .merge(orgs::router())
        .merge(access::router())
        .merge(sites::router())
        .merge(rules::router())
        .merge(certs::router())
        .merge(events::router())
        .merge(insight::router())
        .merge(feeds::router())
        .merge(ops::router())
        .split_for_parts()
}

async fn health(axum::extract::State(app): axum::extract::State<App>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&app.db).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "database"),
    }
}

fn router(app: App) -> Router {
    let (api, doc) = api();
    let web = ServeDir::new(&app.cfg.web_dir)
        .fallback(ServeFile::new(app.cfg.web_dir.join("index.html")));
    let h = |k, v| SetResponseHeaderLayer::if_not_present(k, HeaderValue::from_static(v));
    // Swagger UI cần script/style nội tuyến nên dùng CSP riêng cho /docs.
    let docs = Router::new()
        .merge(SwaggerUi::new("/docs").url("/api/openapi.json", doc))
        .layer(h(header::CONTENT_SECURITY_POLICY, "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"));
    let all = Router::new()
        .nest("/api/v1", api.fallback(|| async { error::ApiError::NotFound }).layer(axum::middleware::map_response(error::normalize)).layer(h(header::CACHE_CONTROL, "no-store")))
        .merge(docs)
        .route("/healthz", get(health))
        .merge(internal::router())
        .fallback_service(web)
        .layer(h(header::CONTENT_SECURITY_POLICY, "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"))
        .layer(h(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(h(header::REFERRER_POLICY, "same-origin"))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(app);
    // Bọc ngoài để đổi phương thức trước khi định tuyến.
    Router::new()
        .fallback_service(all)
        .layer(axum::middleware::map_request(method_override))
}

/// Một số thư viện HTTP (HarmonyOS) không gửi được PATCH: nhận POST kèm `X-HTTP-Method-Override: PATCH`.
async fn method_override(mut r: axum::extract::Request) -> axum::extract::Request {
    if r.method() == Method::POST
        && r.headers()
            .get("x-http-method-override")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"PATCH"))
    {
        *r.method_mut() = Method::PATCH;
    }
    r
}

#[tokio::main]
async fn main() -> Result<()> {
    // `waf-api openapi` in tài liệu ra stdout, không cần cơ sở dữ liệu.
    if std::env::args().nth(1).as_deref() == Some("openapi") {
        println!("{}", api().1.to_pretty_json()?);
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sqlx=warn,hickory_proto=error".into()),
        )
        .init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = Config::parse();
    let db = PgPoolOptions::new()
        .max_connections(30)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&cfg.database_url)
        .await
        .context("kết nối PostgreSQL")?;
    sqlx::migrate!().run(&db).await.context("chạy migration")?;
    let listen = cfg.listen.clone();
    let app = App::new(cfg, db)?;
    routes::auth::bootstrap(&app).await?;
    tokio::spawn(snapshot::watch_version(app.clone()));
    tokio::spawn(acme::run(app.clone()));
    tokio::spawn(jobs::cleanup(app.clone()));
    tokio::spawn(jobs::alerts(app.clone()));
    tokio::spawn(feeds::run(app.clone()));
    let l = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("mở cổng {listen}"))?;
    tracing::info!(%listen, "control plane sẵn sàng");
    axum::serve(
        l,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("đăng ký SIGTERM");
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
    })
    .await?;
    Ok(())
}
