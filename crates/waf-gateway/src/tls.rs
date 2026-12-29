//! Chọn chứng chỉ theo SNI, cập nhật nóng cùng cấu hình.

use crate::runtime::State;
use async_trait::async_trait;
use pingora::{
    listeners::TlsAccept,
    protocols::tls::TlsRef,
    tls::{
        ext,
        pkey::{PKey, Private},
        ssl::NameType,
        x509::X509,
    },
};
use std::sync::Arc;

pub struct Cert {
    leaf: X509,
    chain: Vec<X509>,
    key: PKey<Private>,
}

impl Cert {
    pub fn parse(cert_pem: &str, key_pem: &str) -> anyhow::Result<Self> {
        let mut all = X509::stack_from_pem(cert_pem.as_bytes())?.into_iter();
        let leaf = all
            .next()
            .ok_or_else(|| anyhow::anyhow!("PEM không có chứng chỉ"))?;
        let key = PKey::private_key_from_pem(key_pem.as_bytes())?;
        anyhow::ensure!(
            leaf.public_key()?.public_eq(&key),
            "khoá riêng không khớp chứng chỉ"
        );
        Ok(Self {
            leaf,
            chain: all.collect(),
            key,
        })
    }
}

pub struct SniResolver(pub Arc<State>);

#[async_trait]
impl TlsAccept for SniResolver {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let Some(name) = ssl
            .servername(NameType::HOST_NAME)
            .map(str::to_ascii_lowercase)
        else {
            return;
        };
        let rt = self.0.runtime.load();
        // Không có chứng chỉ phù hợp thì để bắt tay thất bại thay vì trả chứng chỉ của khách khác.
        let Some(c) = rt.cert(&name) else {
            tracing::debug!(%name, "không có chứng chỉ");
            return;
        };
        let mut set = || -> Result<(), pingora::tls::error::ErrorStack> {
            ext::ssl_use_certificate(ssl, &c.leaf)?;
            ext::ssl_use_private_key(ssl, &c.key)?;
            c.chain
                .iter()
                .try_for_each(|x| ext::ssl_add_chain_cert(ssl, x))
        };
        if let Err(e) = set() {
            tracing::error!(%name, "gắn chứng chỉ lỗi: {e}");
        }
    }
}
