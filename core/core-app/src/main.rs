use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use clap::Parser;
use core_engine::{
    CoreConfig, Destination, DnsRuleConfig, DnsServerConfig, EngineState, IngressKind,
    UdpUpstreamTransport, build_socks5_udp_packet, cache_dns_response, connect_udp_via_upstream,
    connect_via_upstream, dns_ttl_seconds, dns_upstream_candidates, fetch_cached_dns_response,
    log_startup, mark_connected, parse_destination, parse_socks5_udp_packet, read_destination,
    record_tcp_connect_start, relay_tcp_streams, rewrite_dns_id, send_socks_reply,
};
use core_observability::{MetricsBundle, init_logging};
use core_pipeline::PipelineStage;
use core_session::TerminationReason;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record};
use hickory_proto::rr::RecordType;
use hickory_resolver::Resolver;
use hickory_resolver::config::{LookupIpStrategy, ResolverConfig, ResolverOpts};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::system_conf::read_system_conf;
use reqwest::Url;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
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
    log_startup(&state);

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

#[derive(Debug, Clone)]
struct SelectedDnsServer {
    tag: String,
    kind: String,
    address: Option<String>,
    connect_address: Option<String>,
    detour: String,
    ipv6: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    fallback: bool,
}

#[derive(Debug, Deserialize)]
struct PacketConnectRequest {
    protocol: String,
    host: String,
    port: u16,
    family: Option<String>,
}

#[derive(Debug)]
struct SkipServerVerification {
    delegate: Arc<dyn ServerCertVerifier>,
}

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.delegate.supported_verify_schemes()
    }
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

fn is_benign_upstream_close(err: &anyhow::Error) -> bool {
    let message = err.to_string();
    message.contains("peer closed connection without sending TLS close_notify")
        || message.contains("unexpected eof")
}

async fn handle_socks_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    engine: Arc<EngineState>,
) -> Result<()> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        bail!("unsupported socks version {}", greeting[0]);
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[5, 0]).await?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 {
        bail!("invalid socks request version");
    }

    let destination = engine.restore_fake_ip_destination(&read_destination(&mut stream, header[3]).await?);
    let route = engine.resolve_route(&destination, if header[1] == 3 { "udp" } else { "tcp" });
    let session = engine.begin_session(
        if header[1] == 3 {
            IngressKind::SocksUdp
        } else {
            IngressKind::SocksTcp
        },
        if header[1] == 3 { "udp" } else { "tcp" },
        peer.to_string(),
        &route.route_decision,
        &route.upstream_mode,
    );
    record_tcp_connect_start(
        &engine,
        &session.protocol,
        &session.route_decision,
        &session.upstream_mode,
    );

    match header[1] {
        1 => handle_tcp_connect(stream, destination, route, session, engine).await,
        3 => handle_udp_associate(stream, session, engine).await,
        _ => {
            send_socks_reply(&mut stream, 0x07, &SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            engine.close_session(session.session_id, TerminationReason::InternalError);
            bail!("unsupported socks command {}", header[1]);
        }
    }
}

async fn handle_packet_connection(
    mut stream: TcpStream,
    _peer: SocketAddr,
    engine: Arc<EngineState>,
) -> Result<()> {
    let request = read_packet_connect_request(&mut stream).await?;
    let family = request.family.as_deref().unwrap_or("ipv4");
    if let Err(err) = validate_packet_request_family(&request.protocol, family, &request.host) {
        stream.write_all(b"ERR unsupported_family\n").await?;
        return Err(err);
    }
    if request.protocol.eq_ignore_ascii_case("dns") {
        let packet_len = stream.read_u16().await? as usize;
        let mut packet = vec![0u8; packet_len];
        stream.read_exact(&mut packet).await?;
        let response = match process_dns_packet(
            &engine,
            IngressKind::Tun,
            "packet-dns".to_string(),
            packet,
        )
        .await
        {
            Ok(response) => response,
            Err(err) => {
                warn!(error = %err, "packet ingress dns request failed");
                return Err(err);
            }
        };
        stream.write_u16(response.len().try_into().context("dns response too large")?)
            .await?;
        stream.write_all(&response).await?;
        stream.flush().await?;
        return Ok(());
    }
    if !request.protocol.eq_ignore_ascii_case("tcp") {
        stream.write_all(b"ERR unsupported_protocol\n").await?;
        bail!("unsupported packet protocol {}", request.protocol);
    }

    let destination = engine.restore_fake_ip_destination(&Destination {
        host: request.host,
        port: request.port,
    });
    let route = engine.resolve_route(&destination, "tcp");
    let session = engine.begin_session(
        IngressKind::Tun,
        "tcp",
        format_target_for_session(&destination.host, destination.port),
        &route.route_decision,
        &route.upstream_mode,
    );
    record_tcp_connect_start(
        &engine,
        &session.protocol,
        &session.route_decision,
        &session.upstream_mode,
    );

    if route.route_decision == "reject" {
        stream.write_all(b"ERR rejected\n").await?;
        engine.metrics.record_pipeline(
            PipelineStage::RouteMatch,
            "tcp",
            &session.route_decision,
            &session.upstream_mode,
            0,
            0.1,
            Some("rejected"),
        );
        engine.close_session(session.session_id, TerminationReason::InternalError);
        bail!("route rejected packet destination {}", destination.host);
    }

    let connect_started = std::time::Instant::now();
    let mut outbound = match connect_via_upstream(&route.upstream, &destination).await {
        Ok(stream) => stream,
        Err(err) => {
            stream.write_all(b"ERR upstream_connect_failed\n").await?;
            engine.metrics.record_pipeline(
                PipelineStage::UpstreamSelect,
                "tcp",
                &session.route_decision,
                &session.upstream_mode,
                0,
                connect_started.elapsed().as_secs_f64() * 1000.0,
                Some("upstream_connect_failed"),
            );
            engine.close_session(session.session_id, TerminationReason::UpstreamConnectFailed);
            return Err(err);
        }
    };

    stream.write_all(b"OK\n").await?;
    mark_connected(&engine, session.session_id);
    engine.metrics.record_pipeline(
        PipelineStage::UpstreamSelect,
        "tcp",
        &session.route_decision,
        &session.upstream_mode,
        0,
        connect_started.elapsed().as_secs_f64() * 1000.0,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::Forward,
        "tcp",
        &session.route_decision,
        &session.upstream_mode,
        0,
        0.1,
        None,
    );
    relay_tcp_streams(
        &engine,
        session.session_id,
        &session.route_decision,
        &session.upstream_mode,
        &mut stream,
        &mut outbound,
        "tcp",
    )
    .await
}

fn format_target_for_session(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn validate_packet_request_family(protocol: &str, family: &str, host: &str) -> Result<()> {
    match family {
        "ipv4" => {
            if let Ok(IpAddr::V6(_)) = host.parse::<IpAddr>() {
                bail!("ipv4 packet family does not accept ipv6 literal destination");
            }
            Ok(())
        }
        "ipv6" => {
            if protocol.eq_ignore_ascii_case("dns") {
                return Ok(());
            }
            match host.parse::<IpAddr>() {
                Ok(IpAddr::V6(_)) => Ok(()),
                Ok(IpAddr::V4(_)) => {
                    bail!("ipv6 packet family does not accept ipv4 literal destination")
                }
                Err(_) => bail!("ipv6 packet family currently requires an ipv6 literal destination"),
            }
        }
        other => bail!("unsupported packet address family {}", other),
    }
}

async fn handle_tcp_connect(
    mut stream: TcpStream,
    destination: Destination,
    route: core_engine::ResolvedRoute,
    session: core_engine::SessionContext,
    engine: Arc<EngineState>,
) -> Result<()> {
    if route.route_decision == "reject" {
        send_socks_reply(&mut stream, 0x02, &SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        engine.metrics.record_pipeline(
            PipelineStage::RouteMatch,
            "tcp",
            &session.route_decision,
            &session.upstream_mode,
            0,
            0.1,
            Some("rejected"),
        );
        engine.close_session(session.session_id, TerminationReason::InternalError);
        bail!("route rejected destination {}", destination.host);
    }
    let connect_started = std::time::Instant::now();
    let mut outbound = match connect_via_upstream(&route.upstream, &destination).await {
        Ok(stream) => stream,
        Err(err) => {
            send_socks_reply(&mut stream, 0x05, &SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            engine.metrics.record_pipeline(
                PipelineStage::UpstreamSelect,
                "tcp",
                &session.route_decision,
                &session.upstream_mode,
                0,
                connect_started.elapsed().as_secs_f64() * 1000.0,
                Some("upstream_connect_failed"),
            );
            engine.close_session(session.session_id, TerminationReason::UpstreamConnectFailed);
            return Err(err);
        }
    };

    let local = SocketAddr::from(([0, 0, 0, 0], 0));
    send_socks_reply(&mut stream, 0x00, &local).await?;
    mark_connected(&engine, session.session_id);
    engine.metrics.record_pipeline(
        PipelineStage::UpstreamSelect,
        "tcp",
        &session.route_decision,
        &session.upstream_mode,
        0,
        connect_started.elapsed().as_secs_f64() * 1000.0,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::Forward,
        "tcp",
        &session.route_decision,
        &session.upstream_mode,
        0,
        0.1,
        None,
    );
    relay_tcp_streams(
        &engine,
        session.session_id,
        &session.route_decision,
        &session.upstream_mode,
        &mut stream,
        &mut outbound,
        "tcp",
    )
    .await
}

async fn handle_udp_associate(
    mut stream: TcpStream,
    session: core_engine::SessionContext,
    engine: Arc<EngineState>,
) -> Result<()> {
    let bind_ip = stream.local_addr()?.ip();
    let udp_socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let bind_addr = udp_socket.local_addr()?;
    send_socks_reply(&mut stream, 0x00, &bind_addr).await?;

    match engine.config.upstream.mode.as_str() {
        "direct" | "ss" => {
            let transport = connect_udp_via_upstream(&engine.config.upstream, None).await?;
            relay_udp_with_transport(stream, udp_socket, session, engine, transport).await
        }
        "trojan" => relay_udp_with_lazy_transport(stream, udp_socket, session, engine).await,
        other => {
            engine.close_session(session.session_id, TerminationReason::InternalError);
            bail!("udp relay does not support upstream mode {}", other);
        }
    }
}

async fn relay_udp_with_lazy_transport(
    mut stream: TcpStream,
    udp_socket: UdpSocket,
    session: core_engine::SessionContext,
    engine: Arc<EngineState>,
) -> Result<()> {
    let mut control = [0u8; 1];
    let mut client_addr: Option<SocketAddr> = None;
    let mut client_buffer = vec![0u8; 65535];
    let mut upstream_buffer = vec![0u8; 65535];
    let mut transport: Option<UdpUpstreamTransport> = None;
    let mut upstream_destination: Option<Destination> = None;

    loop {
        tokio::select! {
            read = stream.read(&mut control) => {
                match read {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            recv = udp_socket.recv_from(&mut client_buffer) => {
                let (size, src) = recv?;
                if client_addr.is_none() {
                    client_addr = Some(src);
                }
                if Some(src) != client_addr {
                    continue;
                }
                let (destination, payload) = parse_socks5_udp_packet(&client_buffer[..size])?;
                let destination = engine.restore_fake_ip_destination(&destination);
                let needs_new_transport = upstream_destination.as_ref() != Some(&destination);
                if needs_new_transport {
                    let route = engine.resolve_route(&destination, "udp");
                    if route.route_decision == "reject" {
                        engine.metrics.record_pipeline(
                            PipelineStage::RouteMatch,
                            "udp",
                            &session.route_decision,
                            &session.upstream_mode,
                            0,
                            0.1,
                            Some("rejected"),
                        );
                        continue;
                    }
                    transport = Some(connect_udp_via_upstream(&route.upstream, Some(&destination)).await?);
                    upstream_destination = Some(destination.clone());
                }
                if let Some(transport) = transport.as_mut() {
                    transport.send_to(&destination, payload).await?;
                }
                engine.metrics.record_pipeline(PipelineStage::Forward, "udp", &session.route_decision, &session.upstream_mode, payload.len() as u64, 0.1, None);
                engine.metrics.record_flow_bytes("udp", "ingress", &session.route_decision, &session.upstream_mode, payload.len() as u64);
            }
            recv = async { transport.as_mut().unwrap().recv_from(&mut upstream_buffer).await }, if transport.is_some() => {
                let (size, destination) = recv?;
                if let Some(client_addr) = client_addr {
                    let packet = build_socks5_udp_packet(&destination, &upstream_buffer[..size])?;
                    udp_socket.send_to(&packet, client_addr).await?;
                    engine.metrics.record_pipeline(PipelineStage::EgressTx, "udp", &session.route_decision, &session.upstream_mode, size as u64, 0.1, None);
                    engine.metrics.record_flow_bytes("udp", "egress", &session.route_decision, &session.upstream_mode, size as u64);
                }
            }
        }
    }

    engine.close_session(session.session_id, TerminationReason::Normal);
    Ok(())
}

async fn relay_udp_with_transport(
    mut stream: TcpStream,
    udp_socket: UdpSocket,
    session: core_engine::SessionContext,
    engine: Arc<EngineState>,
    mut transport: UdpUpstreamTransport,
) -> Result<()> {
    let mut control = [0u8; 1];
    let mut client_addr: Option<SocketAddr> = None;
    let mut client_buffer = vec![0u8; 65535];
    let mut upstream_buffer = vec![0u8; 65535];

    loop {
        tokio::select! {
            read = stream.read(&mut control) => {
                match read {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            recv = udp_socket.recv_from(&mut client_buffer) => {
                let (size, src) = recv?;
                if client_addr.is_none() {
                    client_addr = Some(src);
                }
                if Some(src) != client_addr {
                    continue;
                }
                let (destination, payload) = parse_socks5_udp_packet(&client_buffer[..size])?;
                let destination = engine.restore_fake_ip_destination(&destination);
                transport.send_to(&destination, payload).await?;
                engine.metrics.record_pipeline(PipelineStage::Forward, "udp", &session.route_decision, &session.upstream_mode, payload.len() as u64, 0.1, None);
                engine.metrics.record_flow_bytes("udp", "ingress", &session.route_decision, &session.upstream_mode, payload.len() as u64);
            }
            recv = transport.recv_from(&mut upstream_buffer) => {
                let (size, destination) = recv?;
                if let Some(client_addr) = client_addr {
                    let packet = build_socks5_udp_packet(&destination, &upstream_buffer[..size])?;
                    udp_socket.send_to(&packet, client_addr).await?;
                    engine.metrics.record_pipeline(PipelineStage::EgressTx, "udp", &session.route_decision, &session.upstream_mode, size as u64, 0.1, None);
                    engine.metrics.record_flow_bytes("udp", "egress", &session.route_decision, &session.upstream_mode, size as u64);
                }
            }
        }
    }

    engine.close_session(session.session_id, TerminationReason::Normal);
    Ok(())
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

async fn handle_dns_request(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    packet: Vec<u8>,
    engine: Arc<EngineState>,
) -> Result<()> {
    let response = process_dns_packet(&engine, IngressKind::Dns, peer.to_string(), packet).await?;
    socket.send_to(&response, peer).await?;
    Ok(())
}

async fn process_dns_packet(
    engine: &Arc<EngineState>,
    ingress: IngressKind,
    target: String,
    packet: Vec<u8>,
) -> Result<Vec<u8>> {
    let message = Message::from_vec(&packet)?;
    let query = message
        .queries()
        .first()
        .ok_or_else(|| anyhow!("dns request missing question"))?;
    let route = engine.resolve_route(
        &Destination {
            host: query.name().to_utf8(),
            port: 53,
        },
        "dns",
    );
    let session = engine.begin_session(
        ingress,
        "dns",
        target,
        &route.route_decision,
        &route.upstream_mode,
    );
    let cache_key = format!("{}:{:?}", query.name(), query.query_type());

    engine.metrics.record_pipeline(
        PipelineStage::IngressRx,
        "dns",
        &session.route_decision,
        &session.upstream_mode,
        packet.len() as u64,
        0.1,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::Classify,
        "dns",
        &session.route_decision,
        &session.upstream_mode,
        packet.len() as u64,
        0.1,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::DnsResolve,
        "dns",
        &session.route_decision,
        &session.upstream_mode,
        packet.len() as u64,
        0.1,
        None,
    );

    if engine.config.dns.cache {
        if let Some(cached) = fetch_cached_dns_response(&engine.dns_cache, &cache_key) {
            let response = rewrite_dns_id(&cached.response, message.id())?;
            engine.metrics.record_flow_bytes(
                "dns",
                "egress",
                &session.route_decision,
                &session.upstream_mode,
                cached.response.len() as u64,
            );
            engine.close_session(session.session_id, TerminationReason::Normal);
            return Ok(response);
        }
    }

    let response = maybe_apply_fake_ip_response(
        engine,
        &packet,
        &exchange_dns_packet(engine, &packet).await?,
    )?;

    if engine.config.dns.cache {
        let ttl = dns_ttl_seconds(&response).unwrap_or(engine.config.dns.ttl_seconds.unwrap_or(30));
        cache_dns_response(&engine.dns_cache, cache_key, response.clone(), ttl);
    }

    engine.metrics.record_flow_bytes(
        "dns",
        "ingress",
        &session.route_decision,
        &session.upstream_mode,
        packet.len() as u64,
    );
    engine.metrics.record_flow_bytes(
        "dns",
        "egress",
        &session.route_decision,
        &session.upstream_mode,
        response.len() as u64,
    );
    engine.metrics.record_pipeline(
        PipelineStage::EgressTx,
        "dns",
        &session.route_decision,
        &session.upstream_mode,
        response.len() as u64,
        0.1,
        None,
    );
    engine.close_session(session.session_id, TerminationReason::Normal);
    Ok(response)
}

async fn read_packet_connect_request(stream: &mut TcpStream) -> Result<PacketConnectRequest> {
    let mut buffer = Vec::with_capacity(256);
    loop {
        let mut byte = [0u8; 1];
        let size = stream.read(&mut byte).await?;
        if size == 0 {
            bail!("packet connect request closed before header");
        }
        if byte[0] == b'\n' {
            break;
        }
        buffer.push(byte[0]);
        if buffer.len() > 4096 {
            bail!("packet connect request header too large");
        }
    }
    serde_json::from_slice(&buffer).context("invalid packet connect request")
}

async fn exchange_dns_packet(engine: &EngineState, packet: &[u8]) -> Result<Vec<u8>> {
    let candidates = select_dns_servers(&engine.config, packet)?;
    if candidates.is_empty() {
        bail!("dns upstream candidates are empty");
    }
    let mut last_error = None;
    for server in candidates {
        let result: Result<Vec<u8>> = match server.kind.as_str() {
            "system" => exchange_dns_via_system(engine, packet, &server).await,
            "udp" => exchange_dns_via_udp(engine, packet, &server).await,
            "tcp" => exchange_dns_via_tcp(engine, packet, &server).await,
            "dot" => exchange_dns_via_dot(engine, packet, &server).await,
            "doh" => exchange_dns_via_doh(engine, packet, &server).await,
            other => bail!("unsupported dns server type {}", other),
        };
        match result {
            Ok(response) => return Ok(response),
            Err(err) => {
                let label = server.address.clone().unwrap_or_else(|| server.tag.clone());
                let prefix = if server.fallback {
                    format!("dns fallback {} failed", label)
                } else {
                    format!("dns upstream {} failed", label)
                };
                last_error = Some(anyhow!("{prefix}: {err}"));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("dns resolution failed")))
}

fn maybe_apply_fake_ip_response(
    engine: &EngineState,
    request_packet: &[u8],
    response_packet: &[u8],
) -> Result<Vec<u8>> {
    if !engine.config.dns.fake_ip.enabled {
        return Ok(response_packet.to_vec());
    }
    let request = Message::from_vec(request_packet).context("invalid dns request")?;
    let query = match request.queries().first() {
        Some(query)
            if matches!(query.query_type(), RecordType::A | RecordType::AAAA) =>
        {
            query.clone()
        }
        _ => return Ok(response_packet.to_vec()),
    };
    let domain = query.name().to_utf8();
    let fake_answer = match query.query_type() {
        RecordType::A => engine
            .lookup_or_allocate_fake_ip_v4(&domain)
            .map(|ip| RData::A(A(ip))),
        RecordType::AAAA => engine
            .lookup_or_allocate_fake_ip_v6(&domain)
            .map(|ip| RData::AAAA(AAAA(ip))),
        _ => None,
    };
    let Some(fake_answer) = fake_answer else {
        return Ok(response_packet.to_vec());
    };

    let mut response = Message::from_vec(response_packet).context("invalid dns response")?;
    if response.response_code() != ResponseCode::NoError {
        return Ok(response_packet.to_vec());
    }
    let answer_name = query.name().clone();
    let ttl = dns_ttl_seconds(response_packet)
        .unwrap_or(engine.config.dns.ttl_seconds.unwrap_or(30))
        .min(u64::from(u32::MAX)) as u32;
    response.answers_mut().retain(|record| {
        !(record.record_type() == query.query_type() && record.name() == &answer_name)
    });
    response
        .answers_mut()
        .push(Record::from_rdata(answer_name, ttl, fake_answer));
    response.to_vec().map_err(Into::into)
}

async fn exchange_dns_via_udp(
    engine: &EngineState,
    packet: &[u8],
    server: &SelectedDnsServer,
) -> Result<Vec<u8>> {
    let upstream = server
        .address
        .as_ref()
        .context("udp dns server missing address")?;
    let upstream_destination = parse_destination(upstream)?;
    let mut response = vec![0u8; 4096];
    if server.detour == "proxy" {
        let mut transport =
            connect_udp_via_upstream(&engine.config.upstream, Some(&upstream_destination)).await?;
        timeout(
            Duration::from_secs(10),
            transport.send_to(&upstream_destination, packet),
        )
        .await??;
        let (size, _) =
            timeout(Duration::from_secs(10), transport.recv_from(&mut response)).await??;
        Ok(response[..size].to_vec())
    } else {
        let upstream_socket = UdpSocket::bind("0.0.0.0:0").await?;
        timeout(
            Duration::from_secs(10),
            upstream_socket.send_to(packet, upstream),
        )
        .await??;
        let (size, _) = timeout(
            Duration::from_secs(10),
            upstream_socket.recv_from(&mut response),
        )
        .await??;
        Ok(response[..size].to_vec())
    }
}

async fn exchange_dns_via_tcp(
    engine: &EngineState,
    packet: &[u8],
    server: &SelectedDnsServer,
) -> Result<Vec<u8>> {
    let upstream = server
        .address
        .as_ref()
        .context("tcp dns server missing address")?;
    let upstream_destination = parse_destination(upstream)?;
    let mut stream: Box<dyn core_engine::ProxyStream> = if server.detour == "proxy" {
        connect_via_upstream(&engine.config.upstream, &upstream_destination).await?
    } else {
        Box::new(TcpStream::connect(upstream).await?)
    };
    let packet_len = u16::try_from(packet.len()).context("dns packet too large")?;
    timeout(Duration::from_secs(10), stream.write_u16(packet_len)).await??;
    timeout(Duration::from_secs(10), stream.write_all(packet)).await??;
    timeout(Duration::from_secs(10), stream.flush()).await??;

    let response_len = timeout(Duration::from_secs(10), stream.read_u16()).await?? as usize;
    let mut response = vec![0u8; response_len];
    timeout(Duration::from_secs(10), stream.read_exact(&mut response)).await??;
    Ok(response)
}

async fn exchange_dns_via_dot(
    engine: &EngineState,
    packet: &[u8],
    server: &SelectedDnsServer,
) -> Result<Vec<u8>> {
    let upstream_destination = dot_connect_destination(server)?;
    let stream: Box<dyn core_engine::ProxyStream> = if server.detour == "proxy" {
        connect_via_upstream(&engine.config.upstream, &upstream_destination).await?
    } else {
        Box::new(
            TcpStream::connect(format!(
                "{}:{}",
                upstream_destination.host, upstream_destination.port
            ))
            .await?,
        )
    };
    let connector = build_dns_tls_connector(server.skip_cert_verify)?;
    let server_name = ServerName::try_from(
        server
            .sni
            .clone()
            .unwrap_or_else(|| upstream_destination.host.clone()),
    )
    .map_err(|_| anyhow!("invalid dot server name"))?;
    let mut tls_stream = timeout(
        Duration::from_secs(10),
        connector.connect(server_name, stream),
    )
    .await??;
    let packet_len = u16::try_from(packet.len()).context("dns packet too large")?;
    timeout(Duration::from_secs(10), tls_stream.write_u16(packet_len)).await??;
    timeout(Duration::from_secs(10), tls_stream.write_all(packet)).await??;
    timeout(Duration::from_secs(10), tls_stream.flush()).await??;

    let response_len = timeout(Duration::from_secs(10), tls_stream.read_u16()).await?? as usize;
    let mut response = vec![0u8; response_len];
    timeout(
        Duration::from_secs(10),
        tls_stream.read_exact(&mut response),
    )
    .await??;
    Ok(response)
}

fn dot_connect_destination(server: &SelectedDnsServer) -> Result<Destination> {
    let upstream = server
        .connect_address
        .as_ref()
        .or(server.address.as_ref())
        .context("dot dns server missing address")?;
    if upstream.contains("://") {
        let url = Url::parse(upstream).context("invalid dot connect_address")?;
        return Ok(Destination {
            host: url
                .host_str()
                .context("dot connect_address missing host")?
                .to_string(),
            port: url
                .port_or_known_default()
                .context("dot connect_address missing port")?,
        });
    }
    parse_destination(upstream)
}

async fn exchange_dns_via_doh(
    engine: &EngineState,
    packet: &[u8],
    server: &SelectedDnsServer,
) -> Result<Vec<u8>> {
    let upstream = server
        .address
        .as_ref()
        .context("doh dns server missing address")?;
    let url = Url::parse(upstream).context("invalid doh url")?;
    exchange_dns_via_doh_stream(engine, packet, server, &url).await
}

async fn exchange_dns_via_doh_stream(
    engine: &EngineState,
    packet: &[u8],
    server: &SelectedDnsServer,
    url: &Url,
) -> Result<Vec<u8>> {
    let host = url.host_str().context("doh url missing host")?;
    let destination = doh_connect_destination(server, url)?;
    let stream: Box<dyn core_engine::ProxyStream> = if server.detour == "proxy" {
        connect_via_upstream(&engine.config.upstream, &destination).await?
    } else {
        Box::new(TcpStream::connect(format!("{}:{}", destination.host, destination.port)).await?)
    };
    let mut stream: Box<dyn core_engine::ProxyStream> = if url.scheme() == "https" {
        let connector = build_dns_tls_connector(server.skip_cert_verify)?;
        let server_name =
            ServerName::try_from(server.sni.clone().unwrap_or_else(|| host.to_string()))
                .map_err(|_| anyhow!("invalid doh server name"))?;
        Box::new(
            timeout(
                Duration::from_secs(10),
                connector.connect(server_name, stream),
            )
            .await??,
        )
    } else {
        stream
    };

    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: xun-core-doh/1.0\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        packet.len()
    );
    timeout(
        Duration::from_secs(10),
        stream.write_all(request.as_bytes()),
    )
    .await??;
    timeout(Duration::from_secs(10), stream.write_all(packet)).await??;
    timeout(Duration::from_secs(10), stream.flush()).await??;

    let response = read_http_response(&mut stream, Duration::from_secs(20)).await?;
    if response.status_code / 100 != 2 {
        bail!("doh server returned {}", response.status_code);
    }
    Ok(response.body)
}

fn doh_connect_destination(server: &SelectedDnsServer, url: &Url) -> Result<Destination> {
    if let Some(connect_address) = &server.connect_address {
        if connect_address.contains("://") {
            let connect_url = Url::parse(connect_address).context("invalid doh connect_address")?;
            let host = connect_url.host_str().context("doh connect_address missing host")?;
            let port = connect_url
                .port_or_known_default()
                .context("doh connect_address missing port")?;
            return Ok(Destination {
                host: host.to_string(),
                port,
            });
        }
        return parse_destination(connect_address);
    }
    Ok(Destination {
        host: url.host_str().context("doh url missing host")?.to_string(),
        port: url
            .port_or_known_default()
            .context("doh url missing port")?,
    })
}

async fn exchange_dns_via_system(
    _engine: &EngineState,
    packet: &[u8],
    server: &SelectedDnsServer,
) -> Result<Vec<u8>> {
    let message = Message::from_vec(packet).context("invalid dns packet")?;
    let query = message
        .queries()
        .first()
        .cloned()
        .context("dns packet missing query")?;
    let name = query.name().clone();
    let query_type = query.query_type();
    let mut config = ResolverConfig::new();
    if let Ok((system_config, _opts)) = read_system_conf() {
        config = system_config;
    }
    let mut opts = ResolverOpts::default();
    opts.ip_strategy = if server.ipv6 {
        LookupIpStrategy::Ipv4AndIpv6
    } else {
        LookupIpStrategy::Ipv4Only
    };
    let resolver = Resolver::builder_with_config(config, TokioConnectionProvider::default())
        .with_options(opts)
        .build();
    let mut response = Message::new();
    response.set_id(message.id());
    response.set_message_type(MessageType::Response);
    response.set_op_code(OpCode::Query);
    response.set_recursion_desired(message.recursion_desired());
    response.set_recursion_available(true);
    response.add_query(Query::query(name, query_type));
    match resolver.lookup(response.queries()[0].name().clone(), query_type).await {
        Ok(lookup) => {
            for record in lookup.records() {
                response.add_answer(record.clone());
            }
        }
        Err(err) if err.is_no_records_found() => {
            response.set_response_code(ResponseCode::NoError);
        }
        Err(err) => return Err(err.into()),
    }
    Ok(response.to_vec()?)
}

fn select_dns_servers(config: &CoreConfig, packet: &[u8]) -> Result<Vec<SelectedDnsServer>> {
    let query = Message::from_vec(packet).ok();
    let query_name = query
        .as_ref()
        .and_then(|message| message.queries().first())
        .map(|query| {
            query
                .name()
                .to_utf8()
                .trim_end_matches('.')
                .to_ascii_lowercase()
        });
    let query_type = query
        .as_ref()
        .and_then(|message| message.queries().first())
        .map(|query| query.query_type());
    let matched_rule = config
        .dns
        .rules
        .iter()
        .find(|rule| dns_rule_matches(rule, query_name.as_deref(), query_type));

    if !config.dns.servers.is_empty() {
        return select_schema_dns_servers(&config.dns, matched_rule);
    }
    select_legacy_dns_servers(&config.dns)
}

fn select_legacy_dns_servers(config: &core_engine::DnsConfig) -> Result<Vec<SelectedDnsServer>> {
    let detour = if matches!(config.mode.as_str(), "proxy_udp" | "proxy_tcp" | "fallback") {
        "proxy"
    } else {
        "direct"
    };
    let kind = if config.mode == "proxy_tcp" {
        "tcp".to_string()
    } else {
        dns_server_kind_from_value(&config.upstream)
    };
    let mut servers = dns_upstream_candidates(config)
        .into_iter()
        .map(|upstream| SelectedDnsServer {
            tag: "legacy".to_string(),
            kind: if upstream == "system" {
                "system".to_string()
            } else {
                kind.clone()
            },
            address: if upstream == "system" {
                None
            } else {
                Some(upstream)
            },
            connect_address: None,
            detour: detour.to_string(),
            ipv6: config.ipv6,
            skip_cert_verify: false,
            sni: None,
            fallback: false,
        })
        .collect::<Vec<_>>();
    mark_fallback_servers(
        &mut servers,
        &config.fallback_upstreams,
        &config.policy.fallback_servers,
    );
    Ok(servers)
}

fn select_schema_dns_servers(
    config: &core_engine::DnsConfig,
    matched_rule: Option<&DnsRuleConfig>,
) -> Result<Vec<SelectedDnsServer>> {
    let preferred_tag = matched_rule.and_then(|rule| rule.server.clone());
    let detour_override = matched_rule.and_then(|rule| rule.detour.clone());
    let mut servers = config
        .servers
        .iter()
        .filter(|server| preferred_tag.as_ref().is_none_or(|tag| &server.tag == tag))
        .cloned()
        .collect::<Vec<_>>();
    if servers.is_empty() {
        servers = config.servers.clone();
    }
    servers.sort_by_key(|server| dns_server_priority(&config.strategy, server));

    let mut selected = Vec::new();
    for server in servers {
        let kind = if server.kind.is_empty() {
            server
                .address
                .as_deref()
                .map(dns_server_kind_from_value)
                .unwrap_or_else(|| "udp".to_string())
        } else {
            server.kind.clone()
        };
        let detour = detour_override
            .clone()
            .or_else(|| server.detour.clone())
            .unwrap_or_else(|| "direct".to_string());
        selected.push(SelectedDnsServer {
            tag: if server.tag.is_empty() {
                "primary".to_string()
            } else {
                server.tag.clone()
            },
            kind,
            address: server.address.clone(),
            connect_address: server.connect_address.clone(),
            detour,
            ipv6: server
                .ipv6
                .unwrap_or(config.ipv6 || config.policy.prefer_ipv6),
            skip_cert_verify: server.skip_cert_verify.unwrap_or(false),
            sni: server.sni.clone(),
            fallback: false,
        });
    }

    for upstream in &config.policy.fallback_servers {
        selected.push(SelectedDnsServer {
            tag: "fallback".to_string(),
            kind: dns_server_kind_from_value(upstream),
            address: Some(upstream.clone()),
            connect_address: None,
            detour: "direct".to_string(),
            ipv6: config.ipv6 || config.policy.prefer_ipv6,
            skip_cert_verify: false,
            sni: None,
            fallback: true,
        });
    }
    for upstream in &config.fallback_upstreams {
        selected.push(SelectedDnsServer {
            tag: "fallback".to_string(),
            kind: dns_server_kind_from_value(upstream),
            address: Some(upstream.clone()),
            connect_address: None,
            detour: "direct".to_string(),
            ipv6: config.ipv6 || config.policy.prefer_ipv6,
            skip_cert_verify: false,
            sni: None,
            fallback: true,
        });
    }
    Ok(selected)
}

fn dns_server_priority(strategy: &str, server: &DnsServerConfig) -> (u8, String) {
    let detour = server
        .detour
        .clone()
        .unwrap_or_else(|| "direct".to_string());
    let is_system = server.kind == "system";
    let base = match strategy {
        "proxy_first" if detour == "proxy" => 0,
        "proxy_first" if is_system => 2,
        "proxy_first" => 1,
        "fixed_first" if is_system => 1,
        "fixed_first" => 0,
        _ if is_system => 0,
        _ => 1,
    };
    (base, server.tag.clone())
}

fn dns_rule_matches(
    rule: &DnsRuleConfig,
    query_name: Option<&str>,
    query_type: Option<RecordType>,
) -> bool {
    if let Some(expected_type) = &rule.query_type {
        let actual = query_type
            .map(|kind| kind.to_string().to_ascii_uppercase())
            .unwrap_or_default();
        if actual != expected_type.to_ascii_uppercase() {
            return false;
        }
    }
    match (&rule.matcher, query_name) {
        (Some(matcher), Some(name)) => {
            let matcher = matcher.to_ascii_lowercase();
            matcher == "match-all" || name == matcher || name.ends_with(&format!(".{matcher}"))
        }
        (None, _) => true,
        _ => false,
    }
}

fn dns_server_kind_from_value(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    if lower == "system" {
        "system".to_string()
    } else if lower.starts_with("https://") {
        "doh".to_string()
    } else if lower.starts_with("tls://") {
        "dot".to_string()
    } else if lower.starts_with("tcp://") {
        "tcp".to_string()
    } else {
        "udp".to_string()
    }
}

fn mark_fallback_servers(
    servers: &mut [SelectedDnsServer],
    legacy_fallbacks: &[String],
    policy_fallbacks: &[String],
) {
    for server in servers {
        if let Some(address) = &server.address {
            if legacy_fallbacks.iter().any(|item| item == address)
                || policy_fallbacks.iter().any(|item| item == address)
            {
                server.fallback = true;
            }
        }
    }
}

fn build_dns_tls_connector(skip_cert_verify: bool) -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = if skip_cert_verify {
        let verifier = WebPkiServerVerifier::builder(Arc::new(roots.clone())).build()?;
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification {
                delegate: verifier,
            }))
            .with_no_client_auth()
    } else {
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

struct SimpleHttpResponse {
    status_code: u16,
    body: Vec<u8>,
}

async fn read_http_response(
    stream: &mut Box<dyn core_engine::ProxyStream>,
    read_timeout: Duration,
) -> Result<SimpleHttpResponse> {
    let mut buffer = Vec::with_capacity(4096);
    let header_end = loop {
        let mut chunk = [0u8; 4096];
        let size = timeout(read_timeout, stream.read(&mut chunk)).await??;
        if size == 0 {
            bail!("unexpected eof while reading http response");
        }
        buffer.extend_from_slice(&chunk[..size]);
        if let Some(index) = find_header_end(&buffer) {
            break index;
        }
        if buffer.len() > 1024 * 1024 {
            bail!("http response headers too large");
        }
    };

    let mut body = buffer[(header_end + 4)..].to_vec();
    let header_text = String::from_utf8_lossy(&buffer[..header_end]);
    let mut lines = header_text.lines();
    let status_line = lines.next().context("missing http status line")?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .context("missing http status code")?
        .parse::<u16>()
        .context("invalid http status code")?;

    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name_trimmed = name.trim().to_string();
            let value_trimmed = value.trim().to_string();
            if name_trimmed.eq_ignore_ascii_case("content-length") {
                content_length = value_trimmed.parse::<usize>().ok();
            }
            if name_trimmed.eq_ignore_ascii_case("transfer-encoding")
                && value_trimmed.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    if chunked {
        while !body.windows(5).any(|window| window == b"0\r\n\r\n") {
            let mut chunk = [0u8; 4096];
            let size = timeout(read_timeout, stream.read(&mut chunk)).await??;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
        body = decode_chunked_body(&body)?;
    } else if let Some(expected) = content_length {
        while body.len() < expected {
            let mut chunk = [0u8; 8192];
            let size = timeout(read_timeout, stream.read(&mut chunk)).await??;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
        body.truncate(expected);
    } else {
        loop {
            let mut chunk = [0u8; 8192];
            let size = timeout(read_timeout, stream.read(&mut chunk)).await??;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
    }

    Ok(SimpleHttpResponse { status_code, body })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn decode_chunked_body(buffer: &[u8]) -> Result<Vec<u8>> {
    let mut cursor = 0usize;
    let mut decoded = Vec::new();
    loop {
        let line_end = buffer[cursor..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|offset| cursor + offset)
            .context("invalid chunked response")?;
        let size_text = std::str::from_utf8(&buffer[cursor..line_end])?;
        let size = usize::from_str_radix(size_text.trim(), 16)
            .context("invalid chunk size in chunked response")?;
        cursor = line_end + 2;
        if size == 0 {
            break;
        }
        let end = cursor + size;
        if end > buffer.len() {
            bail!("chunked response truncated");
        }
        decoded.extend_from_slice(&buffer[cursor..end]);
        cursor = end + 2;
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use hickory_proto::rr::Name;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn socks_connect_forwards_tcp_payload_to_upstream() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream bind");
        let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
        tokio::spawn(async move {
            let (mut socket, _) = upstream_listener.accept().await.expect("accept");
            let mut buffer = [0u8; 64];
            let size = socket.read(&mut buffer).await.expect("read");
            socket.write_all(&buffer[..size]).await.expect("write");
        });

        let metrics = Arc::new(MetricsBundle::new("rust-core", "test-scenario").expect("metrics"));
        let config = CoreConfig {
            listeners: core_engine::ListenerConfig {
                socks_addr: "127.0.0.1:0".to_string(),
                packet_addr: "127.0.0.1:0".to_string(),
                ..CoreConfig::default().listeners
            },
            upstream: core_engine::UpstreamConfig {
                mode: "direct".to_string(),
                address: Some(upstream_addr.to_string()),
                node: None,
            },
            ..CoreConfig::default()
        };
        let engine = Arc::new(EngineState::new(config, metrics));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let engine_for_task = Arc::clone(&engine);
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            handle_socks_connection(stream, peer, engine_for_task)
                .await
                .expect("socks handler");
        });

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut auth = [0u8; 2];
        client.read_exact(&mut auth).await.expect("auth");
        assert_eq!(auth, [5, 0]);

        let req = [
            5,
            1,
            0,
            1,
            127,
            0,
            0,
            1,
            (upstream_addr.port() >> 8) as u8,
            (upstream_addr.port() & 0xff) as u8,
        ];
        client.write_all(&req).await.expect("connect req");
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.expect("reply");
        assert_eq!(reply[1], 0);
        client.write_all(b"ping").await.expect("payload");
        client.shutdown().await.expect("shutdown");
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.expect("read");
        assert_eq!(response, b"ping");
    }

    #[tokio::test]
    async fn packet_connect_forwards_tcp_payload_to_upstream() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream bind");
        let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
        tokio::spawn(async move {
            let (mut socket, _) = upstream_listener.accept().await.expect("accept");
            let mut buffer = [0u8; 64];
            let size = socket.read(&mut buffer).await.expect("read");
            socket.write_all(&buffer[..size]).await.expect("write");
        });

        let metrics = Arc::new(MetricsBundle::new("rust-core", "packet-test").expect("metrics"));
        let engine = Arc::new(EngineState::new(
            CoreConfig {
                upstream: core_engine::UpstreamConfig {
                    mode: "direct".to_string(),
                    address: Some(upstream_addr.to_string()),
                    node: None,
                },
                ..CoreConfig::default()
            },
            metrics,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("packet bind");
        let packet_addr = listener.local_addr().expect("packet addr");
        let engine_for_task = Arc::clone(&engine);
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            handle_packet_connection(stream, peer, engine_for_task)
                .await
                .expect("packet handler");
        });

        let mut client = TcpStream::connect(packet_addr).await.expect("connect");
        client
            .write_all(
                format!(
                    "{{\"protocol\":\"tcp\",\"host\":\"127.0.0.1\",\"port\":{}}}\n",
                    upstream_addr.port()
                )
                .as_bytes(),
            )
            .await
            .expect("packet request");
        let mut ack = [0u8; 3];
        client.read_exact(&mut ack).await.expect("ack");
        assert_eq!(&ack, b"OK\n");
        client.write_all(b"ping").await.expect("payload");
        client.shutdown().await.expect("shutdown");
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.expect("read");
        assert_eq!(response, b"ping");
    }

    #[tokio::test]
    async fn packet_connect_accepts_ipv6_literal_destination() {
        let Ok(upstream_listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
        tokio::spawn(async move {
            let (mut socket, _) = upstream_listener.accept().await.expect("accept");
            let mut buffer = [0u8; 64];
            let size = socket.read(&mut buffer).await.expect("read");
            socket.write_all(&buffer[..size]).await.expect("write");
        });

        let metrics = Arc::new(MetricsBundle::new("rust-core", "packet-ipv6-test").expect("metrics"));
        let engine = Arc::new(EngineState::new(CoreConfig::default(), metrics));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("packet bind");
        let packet_addr = listener.local_addr().expect("packet addr");
        let engine_for_task = Arc::clone(&engine);
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            handle_packet_connection(stream, peer, engine_for_task)
                .await
                .expect("packet handler");
        });

        let mut client = TcpStream::connect(packet_addr).await.expect("connect");
        client
            .write_all(
                format!(
                    "{{\"protocol\":\"tcp\",\"host\":\"{}\",\"port\":{},\"family\":\"ipv6\"}}\n",
                    upstream_addr.ip(),
                    upstream_addr.port()
                )
                .as_bytes(),
            )
            .await
            .expect("packet request");
        let mut ack = [0u8; 3];
        client.read_exact(&mut ack).await.expect("ack");
        assert_eq!(&ack, b"OK\n");
        client.write_all(b"ping").await.expect("payload");
        client.shutdown().await.expect("shutdown");
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.expect("read");
        assert_eq!(response, b"ping");
    }

    #[tokio::test]
    async fn packet_dns_uses_kernel_dns_chain() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream dns");
        let upstream_addr = upstream.local_addr().expect("upstream dns addr");
        tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            let (size, peer) = upstream.recv_from(&mut buffer).await.expect("recv dns");
            let request = Message::from_vec(&buffer[..size]).expect("parse dns request");
            let query = request.queries().first().expect("dns query").clone();
            let mut response = Message::new();
            response.set_id(request.id());
            response.set_message_type(MessageType::Response);
            response.set_op_code(OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(A(Ipv4Addr::new(1, 1, 1, 1))),
            ));
            upstream
                .send_to(&response.to_vec().expect("dns response"), peer)
                .await
                .expect("send dns");
        });

        let metrics = Arc::new(MetricsBundle::new("rust-core", "packet-dns-test").expect("metrics"));
        let engine = Arc::new(EngineState::new(
            CoreConfig {
                dns: core_engine::DnsConfig {
                    strategy: "fixed_first".to_string(),
                    servers: vec![core_engine::DnsServerConfig {
                        tag: "test".to_string(),
                        kind: "udp".to_string(),
                        address: Some(upstream_addr.to_string()),
                        connect_address: None,
                        detour: Some("direct".to_string()),
                        ipv6: Some(false),
                        skip_cert_verify: Some(false),
                        sni: None,
                    }],
                    cache: false,
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("packet bind");
        let packet_addr = listener.local_addr().expect("packet addr");
        let engine_for_task = Arc::clone(&engine);
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            handle_packet_connection(stream, peer, engine_for_task)
                .await
                .expect("packet dns handler");
        });

        let mut request = Message::new();
        request.set_id(9);
        request.add_query(Query::query(
            Name::from_ascii("example.com.").expect("name"),
            RecordType::A,
        ));
        let request = request.to_vec().expect("request bytes");

        let mut client = TcpStream::connect(packet_addr).await.expect("connect");
        client
            .write_all(b"{\"protocol\":\"dns\",\"host\":\"dns.packet\",\"port\":53,\"family\":\"ipv6\"}\n")
            .await
            .expect("packet request");
        client
            .write_u16(request.len().try_into().expect("len"))
            .await
            .expect("write len");
        client.write_all(&request).await.expect("write dns");
        let response_len = client.read_u16().await.expect("read len") as usize;
        let mut response = vec![0u8; response_len];
        client.read_exact(&mut response).await.expect("read response");
        let response = Message::from_vec(&response).expect("parse dns response");
        assert_eq!(response.id(), 9);
        assert_eq!(response.answers().len(), 1);
    }

    #[test]
    fn fake_ip_rewrites_a_answer_and_keeps_query_id() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-rewrite").expect("metrics"));
        let engine = Arc::new(EngineState::new(
            CoreConfig {
                dns: core_engine::DnsConfig {
                    fake_ip: core_engine::DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/15".to_string()),
                        range_v6: Some("fd00:198:18::/48".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        ));

        let name = Name::from_ascii("example.com.").expect("dns name");
        let mut request = Message::new();
        request.set_id(7);
        request.add_query(Query::query(name.clone(), RecordType::A));

        let mut response = Message::new();
        response.set_id(7);
        response.set_message_type(MessageType::Response);
        response.set_op_code(OpCode::Query);
        response.add_query(Query::query(name.clone(), RecordType::A));
        response.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));

        let rewritten = maybe_apply_fake_ip_response(
            &engine,
            &request.to_vec().expect("request bytes"),
            &response.to_vec().expect("response bytes"),
        )
        .expect("rewrite response");
        let rewritten = Message::from_vec(&rewritten).expect("parse rewritten response");

        assert_eq!(rewritten.id(), 7);
        assert_eq!(rewritten.answers().len(), 1);
        let fake_ip = match rewritten.answers()[0].data() {
            RData::A(ip) => ip.0,
            other => panic!("unexpected answer data: {other:?}"),
        };
        assert!(fake_ip.octets()[0] == 198 && fake_ip.octets()[1] == 18);
    }

    #[test]
    fn fake_ip_rewrites_aaaa_answer_and_keeps_query_id() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-rewrite-v6").expect("metrics"));
        let engine = Arc::new(EngineState::new(
            CoreConfig {
                dns: core_engine::DnsConfig {
                    fake_ip: core_engine::DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/15".to_string()),
                        range_v6: Some("fd00:198:18::/48".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        ));

        let name = Name::from_ascii("example.com.").expect("dns name");
        let mut request = Message::new();
        request.set_id(11);
        request.add_query(Query::query(name.clone(), RecordType::AAAA));

        let mut response = Message::new();
        response.set_id(11);
        response.set_message_type(MessageType::Response);
        response.set_op_code(OpCode::Query);
        response.add_query(Query::query(name.clone(), RecordType::AAAA));
        response.add_answer(Record::from_rdata(
            name,
            60,
            RData::AAAA(AAAA("2606:2800:220:1:248:1893:25c8:1946".parse().expect("ipv6"))),
        ));

        let rewritten = maybe_apply_fake_ip_response(
            &engine,
            &request.to_vec().expect("request bytes"),
            &response.to_vec().expect("response bytes"),
        )
        .expect("rewrite response");
        let rewritten = Message::from_vec(&rewritten).expect("parse rewritten response");

        assert_eq!(rewritten.id(), 11);
        assert_eq!(rewritten.answers().len(), 1);
        let fake_ip = match rewritten.answers()[0].data() {
            RData::AAAA(ip) => ip.0,
            other => panic!("unexpected answer data: {other:?}"),
        };
        assert!(fake_ip.to_string().starts_with("fd00:198:18:"));
    }

    #[test]
    fn doh_connect_destination_prefers_connect_address() {
        let server = SelectedDnsServer {
            tag: "test".to_string(),
            kind: "doh".to_string(),
            address: Some("https://dns.google/dns-query".to_string()),
            connect_address: Some("8.8.8.8:443".to_string()),
            detour: "direct".to_string(),
            ipv6: false,
            skip_cert_verify: false,
            sni: Some("dns.google".to_string()),
            fallback: false,
        };
        let url = Url::parse("https://dns.google/dns-query").expect("url");
        let destination = doh_connect_destination(&server, &url).expect("connect destination");
        assert_eq!(destination.host, "8.8.8.8");
        assert_eq!(destination.port, 443);
    }

    #[test]
    fn dot_connect_destination_prefers_connect_address() {
        let server = SelectedDnsServer {
            tag: "test".to_string(),
            kind: "dot".to_string(),
            address: Some("dns.google:853".to_string()),
            connect_address: Some("1.1.1.1:853".to_string()),
            detour: "direct".to_string(),
            ipv6: false,
            skip_cert_verify: false,
            sni: Some("dns.google".to_string()),
            fallback: false,
        };
        let destination = dot_connect_destination(&server).expect("connect destination");
        assert_eq!(destination.host, "1.1.1.1");
        assert_eq!(destination.port, 853);
    }
}
