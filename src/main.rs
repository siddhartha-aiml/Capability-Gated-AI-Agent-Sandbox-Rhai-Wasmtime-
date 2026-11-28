use std::net::SocketAddr;
use std::process::ExitCode;

use agent_sandbox::Sandbox;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let sandbox = match Sandbox::new() {
        Ok(sandbox) => sandbox,
        Err(err) => {
            tracing::error!(error = %err, "failed to start sandbox");
            return ExitCode::from(1);
        }
    };
    let bind = std::env::var("AGENT_SANDBOX_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let addr: SocketAddr = match bind.parse() {
        Ok(addr) => addr,
        Err(err) => {
            tracing::error!(%bind, %err, "AGENT_SANDBOX_BIND is not a socket address");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = agent_sandbox::serve(sandbox, addr).await {
        tracing::error!(error = %err, "server stopped");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
