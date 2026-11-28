use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::engines::Sandbox;
use crate::error::SandboxError;
use crate::types::{ExecuteRequest, ExecuteResponse};

#[derive(Serialize)]
struct Health {
    status: &'static str,
    engines: [&'static str; 2],
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad(message: String) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message,
        }
    }

    fn internal(message: String) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

pub fn router(sandbox: Sandbox) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/execute", post(execute))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(sandbox)
}

pub async fn serve(sandbox: Sandbox, addr: SocketAddr) -> Result<(), SandboxError> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|err| SandboxError::Internal(format!("bind {addr}: {err}")))?;
    tracing::info!(%addr, "agent sandbox listening");
    serve_listener(sandbox, listener).await
}

pub async fn serve_listener(
    sandbox: Sandbox,
    listener: tokio::net::TcpListener,
) -> Result<(), SandboxError> {
    axum::serve(listener, router(sandbox))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|err| SandboxError::Internal(err.to_string()))
}

async fn shutdown_signal() {
    match tokio::signal::ctrl_c().await {
        Ok(()) => {}
        Err(err) => {
            tracing::warn!(%err, "ctrl-c is unavailable; serving until the process exits");
            std::future::pending::<()>().await;
        }
    }
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        engines: ["rhai", "wasm"],
    })
}

async fn execute(
    State(sandbox): State<Sandbox>,
    Json(request): Json<ExecuteRequest>,
) -> Result<Json<ExecuteResponse>, ApiError> {
    let joined = tokio::task::spawn_blocking(move || sandbox.execute(request))
        .await
        .map_err(|err| ApiError::internal(err.to_string()))?;
    match joined {
        Ok(response) => Ok(Json(response)),
        Err(SandboxError::Invalid(message)) => Err(ApiError::bad(message)),
        Err(SandboxError::Internal(message)) => {
            tracing::error!(error = %message, "sandbox failed");
            Err(ApiError::internal(message))
        }
    }
}
