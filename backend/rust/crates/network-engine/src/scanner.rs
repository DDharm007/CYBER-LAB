use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use shared_core::models::PortScanResult;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

#[derive(Debug, Clone, Deserialize)]
pub struct TcpScanRequest {
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default)]
    pub authorization_confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpScanResponse {
    pub results: Vec<PortScanResult>,
    pub duration_ms: u64,
}

fn default_timeout_ms() -> u64 {
    500
}

fn default_concurrency() -> usize {
    32
}

pub fn service_name(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("ftp"),
        22 => Some("ssh"),
        23 => Some("telnet"),
        25 => Some("smtp"),
        53 => Some("dns"),
        80 => Some("http"),
        110 => Some("pop3"),
        143 => Some("imap"),
        443 => Some("https"),
        445 => Some("smb"),
        3306 => Some("mysql"),
        3389 => Some("rdp"),
        5432 => Some("postgresql"),
        6379 => Some("redis"),
        8000 => Some("http-alt"),
        8080 => Some("http-proxy"),
        8443 => Some("https-alt"),
        _ => None,
    }
}

pub async fn run_tcp_scan(req: TcpScanRequest) -> TcpScanResponse {
    let start = Instant::now();
    let max_conc = req.concurrency.clamp(1, 64);
    let wait_dur = Duration::from_millis(req.timeout_ms.clamp(100, 3000));
    let sem = Arc::new(Semaphore::new(max_conc));
    let mut handles = Vec::new();

    for host in req.hosts {
        let Ok(ip) = IpAddr::from_str(host.trim()) else {
            continue;
        };
        for &port in &req.ports {
            let permit_sem = sem.clone();
            let host_label = host.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit_sem.acquire_owned().await.ok()?;
                let t0 = Instant::now();
                let outcome = timeout(wait_dur, TcpStream::connect((ip, port))).await;
                let (state, latency_ms) = match outcome {
                    Ok(Ok(stream)) => {
                        drop(stream);
                        ("open", Some(t0.elapsed().as_millis() as u64))
                    }
                    Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                        ("closed", Some(t0.elapsed().as_millis() as u64))
                    }
                    Ok(Err(_)) | Err(_) => ("filtered", None),
                };
                Some(PortScanResult {
                    host: host_label,
                    port,
                    state: state.to_string(),
                    service: service_name(port).map(str::to_string),
                    latency_ms,
                })
            }));
        }
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(Some(item)) = handle.await {
            results.push(item);
        }
    }

    results.sort_by(|a, b| a.host.cmp(&b.host).then(a.port.cmp(&b.port)));

    TcpScanResponse {
        results,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}
