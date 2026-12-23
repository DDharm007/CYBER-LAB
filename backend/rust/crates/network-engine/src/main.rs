mod integrity;
mod scanner;

use std::env;
use std::net::SocketAddr;

use axum::{
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use integrity::{hash_directory, IntegrityHashRequest, IntegrityHashResponse};
use scanner::{run_tcp_scan, TcpScanRequest, TcpScanResponse};
use shared_core::{models::HealthResponse, policy::TargetPolicy};
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

pub fn build_router() -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/internal/scan/tcp", post(tcp_scan_handler))
        .route("/internal/integrity/hash", post(integrity_hash_handler))
}

fn verify_internal_token(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    if let Ok(expected) = env::var("RUST_INTERNAL_TOKEN") {
        if !expected.is_empty() {
            let supplied = headers
                .get("x-internal-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if supplied != expected {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "Invalid internal token".to_string(),
                ));
            }
        }
    }
    Ok(())
}

async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "online".to_string(),
        service: "cyber-lab-network-engine".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

async fn tcp_scan_handler(
    headers: HeaderMap,
    Json(payload): Json<TcpScanRequest>,
) -> Result<Json<TcpScanResponse>, (StatusCode, String)> {
    verify_internal_token(&headers)?;

    let policy = TargetPolicy::default();
    for host in &payload.hosts {
        policy
            .validate_target(host, payload.authorization_confirmed)
            .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
    }

    if payload.ports.is_empty() || payload.ports.len() > 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Ports must contain between 1 and 1024 entries".to_string(),
        ));
    }

    Ok(Json(run_tcp_scan(payload).await))
}

async fn integrity_hash_handler(
    headers: HeaderMap,
    Json(payload): Json<IntegrityHashRequest>,
) -> Result<Json<IntegrityHashResponse>, (StatusCode, String)> {
    verify_internal_token(&headers)?;
    hash_directory(&payload.root_path, payload.max_files)
        .map(Json)
        .map_err(|err| (StatusCode::BAD_REQUEST, err))
}

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt().with_env_filter(filter).json().init();

    let bind_addr = env::var("RUST_ENGINE_BIND").unwrap_or_else(|_| "127.0.0.1:8090".to_string());
    let addr: SocketAddr = bind_addr
        .parse()
        .expect("RUST_ENGINE_BIND must be a valid socket address");

    info!(address = %addr, "starting CYBER//LAB rust network-engine");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");

    axum::serve(listener, build_router())
        .await
        .expect("network-engine server terminated unexpectedly");
}

#[cfg(test)]
mod tests {
    use std::fs;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn health_endpoint_returns_online() {
        let app = build_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let payload: HealthResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload.status, "online");
        assert_eq!(payload.service, "cyber-lab-network-engine");
    }

    #[tokio::test]
    async fn tcp_scan_detects_real_ephemeral_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();

        let body = serde_json::json!({
            "hosts": ["127.0.0.1"],
            "ports": [open_port],
            "timeout_ms": 500,
            "concurrency": 4,
            "authorization_confirmed": true
        });

        let app = build_router();
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/scan/tcp")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let parsed: TcpScanResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.results.len(), 1);
        assert_eq!(parsed.results[0].state, "open");
        assert_eq!(parsed.results[0].port, open_port);
    }

    #[tokio::test]
    async fn tcp_scan_rejects_public_and_unconfirmed_targets() {
        let app = build_router();
        let body = serde_json::json!({
            "hosts": ["8.8.8.8"],
            "ports": [80],
            "authorization_confirmed": true
        });
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/scan/tcp")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn integrity_hash_hashes_directory_and_blocks_traversal() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("sample.txt"), b"abc").unwrap();

        let body = serde_json::json!({
            "root_path": dir.path().to_string_lossy(),
            "max_files": 100
        });
        let response = build_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/integrity/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let parsed: IntegrityHashResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(
            parsed.records[0].sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let traversal = serde_json::json!({ "root_path": "../secret" });
        let bad = build_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/integrity/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(traversal.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    }
}
