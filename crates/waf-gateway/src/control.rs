//! Đồng bộ với control plane: long-poll cấu hình, gửi sự kiện, lưu cache mã hoá.

use crate::{
    runtime::{Runtime, State},
    telemetry::Telemetry,
    Args,
};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use std::{path::PathBuf, sync::Arc, time::Duration};
use waf_types::{crypto::SecretBox, Snapshot, TelemetryBatch};

pub struct Control {
    http: reqwest::Client,
    base: String,
    token: String,
    cache: PathBuf,
    secret: SecretBox,
    state: Arc<State>,
    telemetry: Arc<Telemetry>,
}

impl Control {
    pub fn new(a: &Args, state: Arc<State>, telemetry: Arc<Telemetry>) -> Result<Self> {
        let base = a.control_url.trim_end_matches('/').to_owned();
        let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"]
            .iter()
            .any(|p| base.starts_with(p));
        if !base.starts_with("https://") && !local {
            // Cấu hình chứa khoá riêng TLS của khách hàng.
            tracing::warn!(
                "control plane không dùng HTTPS: chỉ chấp nhận trong mạng nội bộ tin cậy"
            );
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(60))
                .build()?,
            base,
            token: a.node_token.trim().to_owned(),
            cache: a.cache_file.clone(),
            secret: SecretBox::derive(a.node_token.trim(), "snapshot-cache"),
            state,
            telemetry,
        })
    }

    pub fn load_cache(&self) {
        let load = || -> Result<Snapshot> {
            let raw = std::fs::read_to_string(&self.cache)?;
            Ok(serde_json::from_slice(&self.secret.open(&raw)?)?)
        };
        match load() {
            Ok(s) => {
                tracing::info!(
                    version = s.version,
                    sites = s.sites.len(),
                    "nạp cấu hình từ cache"
                );
                self.state.runtime.store(Arc::new(Runtime::build(s)));
            }
            Err(e) => tracing::info!("chưa dùng được cache: {e}"),
        }
    }

    fn save_cache(&self, s: &Snapshot) -> Result<()> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        if let Some(d) = self.cache.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = self.cache.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(self.secret.seal(&serde_json::to_vec(s)?)?.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(tmp, &self.cache)?;
        Ok(())
    }

    /// `true` nếu có cấu hình mới.
    async fn poll(&self, version: i64) -> Result<bool> {
        let r = self
            .http
            .get(format!(
                "{}/internal/v1/snapshot?version={version}&wait=25",
                self.base
            ))
            .bearer_auth(&self.token)
            .send()
            .await?;
        match r.status().as_u16() {
            204 => Ok(false),
            200 => {
                let s: Snapshot = r.json().await.context("đọc snapshot")?;
                if let Err(e) = self.save_cache(&s) {
                    tracing::warn!("không ghi được cache {}: {e}", self.cache.display());
                }
                tracing::info!(
                    version = s.version,
                    sites = s.sites.len(),
                    certs = s.certs.len(),
                    "áp dụng cấu hình mới"
                );
                self.state.runtime.store(Arc::new(Runtime::build(s)));
                Ok(true)
            }
            c => bail!("control plane trả về {c}"),
        }
    }

    async fn send(&self, b: &TelemetryBatch) -> Result<()> {
        let r = self
            .http
            .post(format!("{}/internal/v1/telemetry", self.base))
            .bearer_auth(&self.token)
            .json(b)
            .send()
            .await?;
        if !r.status().is_success() {
            bail!("control plane trả về {}", r.status());
        }
        Ok(())
    }

    async fn config_loop(&self) {
        // -1 buộc lấy bản đầy đủ ở lần đầu, kể cả khi cache đã cùng phiên bản.
        let mut version = -1;
        let mut delay = 1;
        loop {
            match self.poll(version).await {
                Ok(_) => {
                    version = self.state.runtime.load().version;
                    delay = 1;
                }
                Err(e) => {
                    tracing::warn!("lấy cấu hình lỗi, thử lại sau {delay}s: {e:#}");
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    delay = (delay * 2).min(30);
                }
            }
        }
    }

    async fn telemetry_loop(&self) {
        let mut pending: Option<TelemetryBatch> = None;
        let mut tick = 0u32;
        loop {
            if !self.telemetry.backlog() || pending.is_some() {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            // Giữ nguyên lô lỗi và gửi lại cùng batch_id để không đếm hai lần.
            let b = pending
                .take()
                .unwrap_or_else(|| self.telemetry.drain(self.state.runtime.load().version));
            if let Err(e) = self.send(&b).await {
                tracing::warn!("gửi telemetry lỗi: {e:#}");
                pending = Some(b);
            }
            tick += 1;
            if tick.is_multiple_of(10) {
                self.state.limiter.cleanup();
                self.state.resolver.cleanup();
                self.state.bots.cleanup();
            }
        }
    }
}

#[async_trait]
impl BackgroundService for Control {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        tokio::select! {
            _ = self.config_loop() => {}
            _ = self.telemetry_loop() => {}
            _ = shutdown.changed() => {}
        }
        // Đẩy nốt dữ liệu còn lại trước khi tắt.
        let b = self.telemetry.drain(self.state.runtime.load().version);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.send(&b)).await;
    }
}
