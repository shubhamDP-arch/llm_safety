use axum::{
    routing::{get, post},
    Router,
};
use std::net::SocketAddr;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

mod detector;
mod mitre;
mod models;
mod routes;
mod sanitizer;

#[tokio::main]
async fn main() {
    // Initialize structured logging with JSON format
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "llm_safety_gateway=debug,tower_http=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    tracing::info!("🛡️  LLM Safety Gateway initializing...");

    // Build application router
    let app = Router::new()
        .route("/health", get(routes::health_check))
        .route("/analyze", post(routes::analyze_prompt))
        .route("/forward", post(routes::forward_to_llm))
        .route("/stats", get(routes::get_stats))
        .layer(TraceLayer::new_for_http());

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    tracing::info!("🚀 Server listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}