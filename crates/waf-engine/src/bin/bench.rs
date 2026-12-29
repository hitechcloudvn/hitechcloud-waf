//! Đo tỉ lệ phát hiện / báo nhầm trên thư mục mẫu kiểu blazehttp:
//! tệp `*.black` là request tấn công thô, `*.white` là request hợp lệ thô.
//!
//! `waf-bench <thư mục> [--sensitivity low|medium|high] [--show fn|fp] [--split tune|holdout]`

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    sync::Mutex,
    time::Instant,
};
use waf_engine::{inspect, Request};
use waf_types::{Category, Policy, Sensitivity};

fn walk(dir: PathBuf, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(p, out);
        } else if p.extension().is_some_and(|x| x == "black" || x == "white") {
            out.push(p);
        }
    }
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(p) = waf_engine::extract::find(b, b"\r\n") {
        let n = std::str::from_utf8(&b[..p])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok());
        let Some(n) = n.filter(|&n| n > 0) else { break };
        b = &b[p + 2..];
        out.extend_from_slice(&b[..n.min(b.len())]);
        b = &b[(n + 2).min(b.len())..];
    }
    out
}

/// FNV-1a trên tên tệp: chia tập cố định, không phụ thuộc thứ tự.
fn bucket(p: &std::path::Path) -> u64 {
    p.file_name()
        .unwrap()
        .as_encoded_bytes()
        .iter()
        .fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ *b as u64).wrapping_mul(0x100000001b3)
        })
        >> 7
        & 1
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let opt = |n: &str| {
        args.iter()
            .position(|a| a == n)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let Some(dir) = args.get(1) else {
        eprintln!("cách dùng: waf-bench <thư mục> [--sensitivity low|medium|high] [--show fn|fp] [--split tune|holdout]");
        std::process::exit(2);
    };
    let sens = match opt("--sensitivity").as_deref() {
        Some("low") => Sensitivity::Low,
        Some("high") => Sensitivity::High,
        _ => Sensitivity::Medium,
    };
    let mut policy = Policy::default();
    for c in Category::ALL {
        policy.sensitivity.insert(c, sens);
    }
    let show = opt("--show").unwrap_or_default();
    let mut files = Vec::new();
    walk(dir.into(), &mut files);
    match opt("--split").as_deref() {
        Some("tune") => files.retain(|p| bucket(p) == 0),
        Some("holdout") => files.retain(|p| bucket(p) == 1),
        _ => {}
    }
    let [tp, fnn, fp, tn] = [(); 4].map(|_| AtomicUsize::new(0));
    let next = AtomicUsize::new(0);
    let times = Mutex::new(Vec::<u128>::new());
    let ids = Mutex::new(BTreeMap::<String, usize>::new());
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(2, |n| n.get()) {
            s.spawn(|| {
                let mut local = Vec::new();
                while let Some(p) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let Ok(raw) = std::fs::read(p) else { continue };
                    let (head, body) = match waf_engine::extract::find(&raw, b"\r\n\r\n") {
                        Some(i) => (&raw[..i], &raw[i + 4..]),
                        None => (&raw[..], &b""[..]),
                    };
                    let head = String::from_utf8_lossy(head);
                    let mut lines = head.split("\r\n");
                    let first = lines.next().unwrap_or("");
                    let (method, rest) = first.split_once(' ').unwrap_or((first, "/"));
                    let uri = rest.rsplit_once(" HTTP/").map_or(rest, |x| x.0);
                    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
                    let headers: Vec<(String, String)> = lines
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().into(), v.trim().into()))
                        .collect();
                    let chunked = headers.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked")
                    });
                    let body = if chunked {
                        dechunk(body)
                    } else {
                        body.to_vec()
                    };
                    let t = Instant::now();
                    let v = inspect(
                        &Request {
                            method,
                            path,
                            query,
                            headers: &headers,
                            body: &body,
                        },
                        &policy,
                    );
                    local.push(t.elapsed().as_nanos());
                    let black = p.extension().unwrap() == "black";
                    let cell = match (black, v.is_attack()) {
                        (true, true) => &tp,
                        (true, false) => &fnn,
                        (false, true) => &fp,
                        _ => &tn,
                    };
                    cell.fetch_add(1, Ordering::Relaxed);
                    if show == "fn" && black && !v.is_attack() {
                        println!(
                            "FN {} {} | {}",
                            p.file_name().unwrap().to_string_lossy(),
                            first.escape_debug().take(260).collect::<String>(),
                            String::from_utf8_lossy(&body)
                                .escape_debug()
                                .take(260)
                                .collect::<String>()
                        );
                    }
                    if !black {
                        for f in &v.findings {
                            *ids.lock().unwrap().entry(f.rule_id.into()).or_default() += 1;
                            if show == "fp" {
                                println!(
                                    "FP {} {} {} {} | {}",
                                    p.file_name().unwrap().to_string_lossy(),
                                    f.rule_id,
                                    f.confidence,
                                    f.location,
                                    f.evidence
                                        .chars()
                                        .take(160)
                                        .collect::<String>()
                                        .escape_debug()
                                );
                            }
                        }
                    }
                }
                times.lock().unwrap().extend(local);
            });
        }
    });
    let [tp, fnn, fp, tn] = [&tp, &fnn, &fp, &tn].map(|a| a.load(Ordering::Relaxed) as f64);
    let mut t = times.into_inner().unwrap();
    t.sort_unstable();
    if t.is_empty() {
        eprintln!("không có mẫu .black/.white");
        std::process::exit(1);
    }
    let pct = |a: f64, b: f64| if b == 0.0 { 0.0 } else { 100.0 * a / b };
    println!("mẫu={} tấn_công={} hợp_lệ={}", t.len(), tp + fnn, fp + tn);
    println!("phát hiện   {:.2}%", pct(tp, tp + fnn));
    println!("báo nhầm    {:.2}%  ({fp})", pct(fp, fp + tn));
    println!("chính xác   {:.2}%", pct(tp + tn, t.len() as f64));
    println!(
        "độ trễ µs   tb={:.1} p50={:.1} p99={:.1}",
        t.iter().sum::<u128>() as f64 / t.len() as f64 / 1e3,
        t[t.len() / 2] as f64 / 1e3,
        t[t.len() * 99 / 100] as f64 / 1e3
    );
    if fp > 0.0 {
        println!("quy tắc báo nhầm: {:?}", ids.into_inner().unwrap());
    }
}
