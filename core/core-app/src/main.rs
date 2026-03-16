use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use clap::Parser;
use core_engine::{CoreConfig, EngineState, handle_dns_request, handle_packet_connection, handle_socks_connection};
use core_observability::{MetricsBundle, init_logging};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{error, info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = load_config(cli.config.as_ref())?;
    let _ = rustls::crypto::ring::default_provider().install_default();

    init_logging(&config.service_name, &config.log_level)?;
    let metrics = Arc::new(MetricsBundle::new(
        &config.target_label,
        &config.scenario_id,
    )?);
    let state = Arc::new(EngineState::new(config.clone(), metrics));

    core_engine::log_startup(&state);

    let mut metrics_server = tokio::spawn(run_metrics_server(
        config.listeners.metrics_addr.parse()?,
        Arc::clone(&state),
    ));
    let mut socks_server = tokio::spawn(run_socks_listener(Arc::clone(&state)));
    let mut dns_server = tokio::spawn(run_dns_server(Arc::clone(&state)));
    let mut packet_server = tokio::spawn(run_packet_listener(Arc::clone(&state)));

    tokio::select! {
        signal = tokio::signal::ctrl_c() => {
            signal?;
            info!("shutdown signal received");
        }
        result = &mut metrics_server => {
            result??;
            info!("metrics server exited");
        }
        result = &mut socks_server => {
            result??;
            info!("socks listener exited");
        }
        result = &mut dns_server => {
            result??;
            info!("dns listener exited");
        }
        result = &mut packet_server => {
            result??;
            info!("packet listener exited");
        }
    }

    metrics_server.abort();
    socks_server.abort();
    dns_server.abort();
    packet_server.abort();
    Ok(())
}

#[derive(Parser, Debug)]
#[command(author, version, about = "Observable proxy kernel baseline")]
struct Cli {
    #[arg(long, env = "CORE_CONFIG")]
    config: Option<PathBuf>,
}

fn load_config(path: Option<&PathBuf>) -> Result<CoreConfig> {
    match path {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("failed to read config {}", path.display()))?;
            serde_yaml::from_str(&raw)
                .with_context(|| format!("failed to parse config {}", path.display()))
        }
        None => Ok(CoreConfig::default()),
    }
}

#[derive(Clone)]
struct AppState {
    engine: Arc<EngineState>,
}

async fn run_metrics_server(addr: SocketAddr, engine: Arc<EngineState>) -> Result<()> {
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .route("/status", get(status_handler))
        .with_state(AppState { engine });

    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn healthz() -> &'static str {
    "ok"
}

async fn status_handler(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(state.engine.status_json())
}

async fn metrics_handler(State(state): State<AppState>) -> Result<String, (StatusCode, String)> {
    state
        .engine
        .metrics
        .render()
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))
}

async fn run_socks_listener(engine: Arc<EngineState>) -> Result<()> {
    let listener = TcpListener::bind(&engine.config.listeners.socks_addr).await?;
    info!(listen_addr = %engine.config.listeners.socks_addr, "socks listener started");

    loop {
        let (stream, peer) = listener.accept().await?;
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            if let Err(err) = handle_socks_connection(stream, peer, engine).await {
                if is_benign_upstream_close(&err) {
                    warn!(error = %err, "upstream closed connection without TLS close_notify");
                } else {
                    error!(error = %err, "socks connection failed");
                }
            }
        });
    }
}

async fn run_packet_listener(engine: Arc<EngineState>) -> Result<()> {
    let listener = TcpListener::bind(&engine.config.listeners.packet_addr).await?;
    info!(listen_addr = %engine.config.listeners.packet_addr, "packet listener started");

    loop {
        let (stream, peer) = listener.accept().await?;
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            if let Err(err) = handle_packet_connection(stream, peer, engine).await {
                if is_benign_upstream_close(&err) {
                    warn!(error = %err, "packet upstream closed connection without TLS close_notify");
                } else {
                    error!(error = %err, "packet connection failed");
                }
            }
        });
    }
}

async fn run_dns_server(engine: Arc<EngineState>) -> Result<()> {
    let socket = Arc::new(UdpSocket::bind(&engine.config.listeners.dns_addr).await?);
    info!(listen_addr = %engine.config.listeners.dns_addr, "dns listener started");
    let mut buffer = vec![0u8; 4096];

    loop {
        let (size, peer) = socket.recv_from(&mut buffer).await?;
        let packet = buffer[..size].to_vec();
        let engine = Arc::clone(&engine);
        let socket = Arc::clone(&socket);
        tokio::spawn(async move {
            if let Err(err) = handle_dns_request(socket, peer, packet, engine).await {
                error!(error = %err, "dns request failed");
            }
        });
    }
}

fn is_benign_upstream_close(err: &anyhow::Error) -> bool {
    let message = err.to_string();
    message.contains("peer closed connection without sending TLS close_notify")
        || message.contains("unexpected eof")
}
