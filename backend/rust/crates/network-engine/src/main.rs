use std::env;
use std::net::SocketAddr;

use axum::{routing::get, Json, Router};
use shared_core::models::HealthResponse;
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

pub fn build_router() -> Router {
    Router::new().route("/health", get(health_handler))
}

async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "online".to_string(),
        service: "cyber-lab-network-engine".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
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
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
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
}
