//! Gom sự kiện và số liệu trong bộ nhớ trước khi gửi về control plane.

use chrono::{DateTime, DurationRound, TimeDelta, Utc};
use dashmap::DashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};
use uuid::Uuid;
use waf_types::{Event, MinuteStat, TelemetryBatch};

const MAX_EVENTS: usize = 20_000;
const BATCH_EVENTS: usize = 2_000;

#[derive(Default)]
pub struct Telemetry {
    events: Mutex<Vec<Event>>,
    dropped: AtomicU64,
    stats: DashMap<(Uuid, DateTime<Utc>), MinuteStat>,
}

pub struct Sample {
    pub status: u16,
    pub blocked: bool,
    pub challenged: bool,
    pub bytes_out: u64,
    pub latency_ms: u64,
}

impl Telemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn event(&self, e: Event) {
        let mut q = self.events.lock().unwrap_or_else(|p| p.into_inner());
        if q.len() < MAX_EVENTS {
            q.push(e);
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record(&self, site: Uuid, s: Sample) {
        let minute = Utc::now()
            .duration_trunc(TimeDelta::minutes(1))
            .unwrap_or_else(|_| Utc::now());
        let mut m = self
            .stats
            .entry((site, minute))
            .or_insert_with(|| MinuteStat {
                site_id: site,
                minute,
                ..Default::default()
            });
        m.requests += 1;
        m.blocked += s.blocked as i64;
        m.challenged += s.challenged as i64;
        match s.status / 100 {
            2 => m.status_2xx += 1,
            3 => m.status_3xx += 1,
            4 => m.status_4xx += 1,
            5 => m.status_5xx += 1,
            _ => {}
        }
        m.bytes_out += s.bytes_out as i64;
        m.latency_ms_sum += s.latency_ms as i64;
    }

    /// Lấy một lô để gửi. Số liệu là phần chênh nên control plane cộng dồn được.
    pub fn drain(&self, config_version: i64) -> TelemetryBatch {
        let events = {
            let mut q = self.events.lock().unwrap_or_else(|p| p.into_inner());
            let n = q.len().min(BATCH_EVENTS);
            q.drain(..n).collect()
        };
        let keys: Vec<_> = self.stats.iter().map(|e| *e.key()).collect();
        TelemetryBatch {
            batch_id: Uuid::new_v4(),
            gateway_version: env!("CARGO_PKG_VERSION").into(),
            config_version,
            dropped_events: self.dropped.swap(0, Ordering::Relaxed),
            events,
            stats: keys
                .into_iter()
                .filter_map(|k| self.stats.remove(&k).map(|(_, v)| v))
                .collect(),
        }
    }

    pub fn backlog(&self) -> bool {
        self.events.lock().unwrap_or_else(|p| p.into_inner()).len() >= BATCH_EVENTS
    }
}
