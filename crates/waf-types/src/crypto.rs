//! Mã hoá đối xứng AES-256-GCM cho khoá riêng TLS, secret TOTP và cache cấu hình.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct SecretBox(Aes256Gcm);

impl SecretBox {
    /// Dẫn xuất khoá từ một bí mật có entropy cao, tách miền bằng `context`.
    pub fn derive(secret: &str, context: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"hitechcloud-waf/v1/");
        h.update((context.len() as u64).to_be_bytes());
        h.update(context.as_bytes());
        h.update(secret.as_bytes());
        Self(Aes256Gcm::new(&h.finalize()))
    }

    pub fn seal(&self, plain: &[u8]) -> Result<String> {
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ct = self
            .0
            .encrypt(Nonce::from_slice(&nonce), plain)
            .map_err(|_| anyhow!("encrypt failed"))?;
        let mut out = nonce.to_vec();
        out.extend(ct);
        Ok(STANDARD.encode(out))
    }

    pub fn open(&self, sealed: &str) -> Result<Vec<u8>> {
        let raw = STANDARD.decode(sealed.trim())?;
        if raw.len() < 12 {
            return Err(anyhow!("ciphertext too short"));
        }
        self.0
            .decrypt(Nonce::from_slice(&raw[..12]), &raw[12..])
            .map_err(|_| anyhow!("decrypt failed (wrong key or corrupted data)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_domain_separation() {
        let a = SecretBox::derive("k", "tls");
        let sealed = a.seal(b"hello").unwrap();
        assert_eq!(a.open(&sealed).unwrap(), b"hello");
        assert!(SecretBox::derive("k", "totp").open(&sealed).is_err());
    }
}
