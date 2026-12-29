use anyhow::{Context, Result};
use std::{net::IpAddr, path::Path};

pub struct Geo(Option<maxminddb::Reader<Vec<u8>>>);

impl Geo {
    pub fn open(path: Option<&Path>) -> Result<Self> {
        Ok(Self(match path {
            Some(p) => Some(
                maxminddb::Reader::open_readfile(p)
                    .with_context(|| format!("mở GeoIP {}", p.display()))?,
            ),
            None => None,
        }))
    }

    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let c: maxminddb::geoip2::Country = self.0.as_ref()?.lookup(ip).ok()??;
        Some(c.country?.iso_code?.to_owned())
    }
}
