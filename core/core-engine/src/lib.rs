mod dns_executor;
mod protocol_executor;
mod runtime;
mod substrate;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, Utc};
use core_observability::MetricsBundle;
use core_pipeline::PipelineStage;
use core_session::{RouteLabels, SessionMeta, SessionRegistry, SessionState, TerminationReason};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use hickory_resolver::system_conf::read_system_conf;
use moka::sync::Cache;
use parking_lot::Mutex;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use shadowsocks::config::ServerAddr as ShadowsocksServerAddr;
use shadowsocks::crypto::CipherKind;
use shadowsocks::net::UdpSocket as ShadowsocksUdpSocket;
use shadowsocks::relay::socks5::Address as ShadowsocksAddress;
use shadowsocks::relay::udprelay::ProxySocket as ShadowsocksProxySocket;
use shadowsocks::ServerConfig as ShadowsocksServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};
use uuid::Uuid;

pub use dns_executor::{handle_dns_request, process_dns_packet};
pub use runtime::{handle_packet_connection, handle_socks_connection};
pub use substrate::RuntimeSubstrate;

pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> ProxyStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type BoxedProxyStream = Box<dyn ProxyStream>;

static RUSTLS_PROVIDER_INIT: Once = Once::new();

pub struct TrojanUdpTransport {
    stream: BoxedProxyStream,
    password_hash: String,
    header_written: bool,
}

pub struct DirectUdpTransport {
    socket: UdpSocket,
    resolved_targets: HashMap<String, SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceEvent {
    pub resource: &'static str,
    pub event: &'static str,
}

pub enum UdpUpstreamTransport {
    Direct(DirectUdpTransport),
    Shadowsocks(ShadowsocksProxySocket<ShadowsocksUdpSocket>),
    Trojan(TrojanUdpTransport),
}

impl UdpUpstreamTransport {
    pub async fn send_to(&mut self, destination: &Destination, payload: &[u8]) -> Result<()> {
        self.send_to_tracked(destination, payload).await.map(|_| ())
    }

    pub async fn send_to_tracked(
        &mut self,
        destination: &Destination,
        payload: &[u8],
    ) -> Result<Option<ResourceEvent>> {
        match self {
            Self::Direct(transport) => {
                let cache_key = format!("{}:{}", destination.host, destination.port);
                let (target_addr, event) = match transport.resolved_targets.get(&cache_key).copied() {
                    Some(addr) => (addr, Some(ResourceEvent {
                        resource: "direct_resolver_cache",
                        event: "hit",
                    })),
                    None => {
                        let addr = resolve_destination(destination).await?;
                        transport.resolved_targets.insert(cache_key, addr);
                        (addr, Some(ResourceEvent {
                            resource: "direct_resolver_cache",
                            event: "miss",
                        }))
                    }
                };
                transport.socket.send_to(payload, target_addr).await?;
                Ok(event)
            }
            Self::Shadowsocks(socket) => {
                let upstream_addr = destination_to_shadowsocks_address(destination);
                socket.send(&upstream_addr, payload).await?;
                Ok(None)
            }
            Self::Trojan(transport) => {
                let destination = normalize_trojan_destination(destination).await?;
                if !transport.header_written {
                    let packet = build_trojan_udp_handshake_packet(
                        &transport.password_hash,
                        &destination,
                        payload,
                    );
                    transport.stream.write_all(&packet).await?;
                    transport.header_written = true;
                } else {
                    let frame = build_trojan_udp_frame(&destination, payload);
                    transport.stream.write_all(&frame).await?;
                }
                transport.stream.flush().await?;
                Ok(None)
            }
        }
    }

    pub async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Destination)> {
        match self {
            Self::Direct(transport) => {
                let (size, src) = transport.socket.recv_from(buffer).await?;
                Ok((
                    size,
                    Destination {
                        host: src.ip().to_string(),
                        port: src.port(),
                    },
                ))
            }
            Self::Shadowsocks(socket) => {
                let (size, upstream_addr, _) = socket.recv(buffer).await?;
                Ok((
                    size,
                    Destination {
                        host: upstream_addr.host(),
                        port: upstream_addr.port(),
                    },
                ))
            }
            Self::Trojan(transport) => {
                read_trojan_udp_frame(&mut transport.stream)
                    .await
                    .map(|(dest, payload)| {
                        let size = payload.len().min(buffer.len());
                        buffer[..size].copy_from_slice(&payload[..size]);
                        (size, dest)
                    })
            }
        }
    }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreConfig {
    pub service_name: String,
    pub scenario_id: String,
    pub target_label: String,
    pub log_level: String,
    pub listeners: ListenerConfig,
    pub tun: TunConfig,
    pub upstream: UpstreamConfig,
    pub dns: DnsConfig,
    pub routes: Vec<RouteRule>,
    pub experiment: ExperimentTags,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub socks_addr: String,
    pub metrics_addr: String,
    pub dns_addr: String,
    pub packet_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunConfig {
    pub enabled: bool,
    pub name: String,
    pub host_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub mode: String,
    pub address: Option<String>,
    #[serde(default)]
    pub node: Option<ProxyNodeConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNodeConfig {
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dns_strategy")]
    pub strategy: String,
    #[serde(default)]
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,
    #[serde(default)]
    pub policy: DnsPolicyConfig,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    #[serde(default)]
    pub fake_ip: DnsFakeIpConfig,
    pub mode: String,
    pub upstream: String,
    pub cache: bool,
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub fallback_upstreams: Vec<String>,
    #[serde(default = "default_true")]
    pub prefer_system_resolvers: bool,
    #[serde(default)]
    pub ipv6: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsServerConfig {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub address: Option<String>,
    pub connect_address: Option<String>,
    pub detour: Option<String>,
    pub ipv6: Option<bool>,
    pub skip_cert_verify: Option<bool>,
    pub sni: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsPolicyConfig {
    #[serde(default = "default_true")]
    pub cache: bool,
    pub cache_ttl_seconds: Option<u64>,
    #[serde(default)]
    pub prefer_ipv6: bool,
    #[serde(default = "default_true")]
    pub prefer_system_resolvers: bool,
    #[serde(default = "default_true")]
    pub skip_private_resolvers_when_proxying: bool,
    #[serde(default)]
    pub fallback_enabled: bool,
    #[serde(default)]
    pub fallback_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsRuleConfig {
    #[serde(rename = "match")]
    pub matcher: Option<String>,
    pub query_type: Option<String>,
    pub server: Option<String>,
    pub detour: Option<String>,
    pub disable_ipv6: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsFakeIpConfig {
    #[serde(default)]
    pub enabled: bool,
    pub range: Option<String>,
    pub range_v6: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRule {
    pub action: String,
    pub r#match: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamMode {
    Direct,
    Socks5,
    HttpConnect,
    Trojan,
    Shadowsocks,
    Reject,
}

impl UpstreamMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Socks5 => "socks5",
            Self::HttpConnect => "http_connect",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "ss",
            Self::Reject => "reject",
        }
    }
}

impl TryFrom<&str> for UpstreamMode {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> Result<Self> {
        match value {
            "direct" => Ok(Self::Direct),
            "socks5" => Ok(Self::Socks5),
            "http_connect" => Ok(Self::HttpConnect),
            "trojan" => Ok(Self::Trojan),
            "ss" => Ok(Self::Shadowsocks),
            "reject" => Ok(Self::Reject),
            other => bail!("unsupported upstream mode {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    Direct,
    Reject,
    Proxy,
}

impl RouteAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject => "reject",
            Self::Proxy => "proxy",
        }
    }
}

impl From<&str> for RouteAction {
    fn from(value: &str) -> Self {
        match value {
            "direct" => Self::Direct,
            "reject" => Self::Reject,
            _ => Self::Proxy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsStrategy {
    SystemFirst,
    ProxyFirst,
    FixedFirst,
}

impl DnsStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemFirst => "system_first",
            Self::ProxyFirst => "proxy_first",
            Self::FixedFirst => "fixed_first",
        }
    }
}

impl TryFrom<&str> for DnsStrategy {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> Result<Self> {
        match value {
            "system_first" => Ok(Self::SystemFirst),
            "proxy_first" => Ok(Self::ProxyFirst),
            "fixed_first" => Ok(Self::FixedFirst),
            other => bail!("unsupported dns strategy {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsServerKind {
    System,
    Udp,
    Tcp,
    Dot,
    Doh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetourMode {
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressProtocol {
    Tcp,
    Udp,
    Dns,
}

impl IngressProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Dns => "dns",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NormalizedConfig {
    pub upstream_mode: UpstreamMode,
    pub dns_strategy: DnsStrategy,
    pub compiled_routes: Vec<CompiledRouteRule>,
}

#[derive(Debug, Clone)]
pub struct CompiledRouteRule {
    action: RouteAction,
    matcher: CompiledRouteMatcher,
}

#[derive(Debug, Clone)]
enum CompiledRouteMatcher {
    MatchAll,
    Predicates(Vec<RoutePredicate>),
    Legacy(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RoutePredicate {
    MatchAll,
    Protocol(String),
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    Port(u16),
    PortRange(u16, u16),
    Ip(String),
    IpCidr(String),
}

#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    pub route_labels: RouteLabels,
    pub upstream: UpstreamConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExperimentTags {
    pub parameter_set: Option<String>,
    pub workload: Option<String>,
    pub execution_mode: Option<String>,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            service_name: "xun-core".to_string(),
            scenario_id: "dev".to_string(),
            target_label: "rust-core".to_string(),
            log_level: "info".to_string(),
            listeners: ListenerConfig {
                socks_addr: "127.0.0.1:1090".to_string(),
                metrics_addr: "127.0.0.1:9000".to_string(),
                dns_addr: "127.0.0.1:1053".to_string(),
                packet_addr: "127.0.0.1:1091".to_string(),
            },
            tun: TunConfig {
                enabled: false,
                name: "tun0".to_string(),
                host_mode: Some("disabled".to_string()),
            },
            upstream: UpstreamConfig {
                mode: "direct".to_string(),
                address: None,
                node: None,
            },
            dns: DnsConfig {
                enabled: true,
                strategy: default_dns_strategy(),
                bootstrap: vec![],
                servers: vec![],
                policy: DnsPolicyConfig {
                    cache: true,
                    cache_ttl_seconds: Some(30),
                    prefer_ipv6: false,
                    prefer_system_resolvers: true,
                    skip_private_resolvers_when_proxying: true,
                    fallback_enabled: true,
                    fallback_servers: vec!["8.8.8.8:53".to_string()],
                },
                rules: vec![],
                fake_ip: DnsFakeIpConfig {
                    enabled: false,
                    range: None,
                    range_v6: None,
                },
                mode: "direct_udp".to_string(),
                upstream: "1.1.1.1:53".to_string(),
                cache: true,
                ttl_seconds: Some(30),
                fallback_upstreams: vec!["8.8.8.8:53".to_string()],
                prefer_system_resolvers: true,
                ipv6: false,
            },
            routes: Vec::new(),
            experiment: ExperimentTags::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IngressKind {
    SocksTcp,
    SocksUdp,
    Dns,
    Tun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionContext {
    pub session_id: Uuid,
    pub ingress: IngressKind,
    pub protocol: String,
    pub client_peer: String,
    pub requested_target: String,
    pub effective_target: String,
    pub route_labels: RouteLabels,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CachedDnsResponse {
    pub response: Vec<u8>,
    pub ttl: Duration,
}

#[derive(Clone)]
pub struct EngineState {
    pub config: CoreConfig,
    pub normalized: Arc<NormalizedConfig>,
    pub metrics: Arc<MetricsBundle>,
    pub runtime: Arc<RuntimeSubstrate>,
    pub sessions: Arc<Mutex<SessionRegistry>>,
    fake_ip_state: Arc<Mutex<FakeIpState>>,
}

#[derive(Debug, Default)]
struct FakeIpState {
    enabled: bool,
    v4: FakeIpPoolV4,
    v6: FakeIpPoolV6,
}

#[derive(Debug, Clone)]
struct FakeIpLease<Ip> {
    ip: Ip,
    expires_at: Instant,
    last_used_at: Instant,
}

#[derive(Debug, Default)]
struct FakeIpPoolV4 {
    range_start: u32,
    range_size: u32,
    next_offset: u32,
    default_ttl: Duration,
    forward: HashMap<String, FakeIpLease<Ipv4Addr>>,
    reverse: HashMap<Ipv4Addr, String>,
}

#[derive(Debug, Default)]
struct FakeIpPoolV6 {
    range_start: u128,
    range_size: u32,
    next_offset: u32,
    default_ttl: Duration,
    forward: HashMap<String, FakeIpLease<Ipv6Addr>>,
    reverse: HashMap<Ipv6Addr, String>,
}

impl EngineState {
    pub fn new(config: CoreConfig, metrics: Arc<MetricsBundle>) -> Self {
        if config.tun.enabled {
            warn!(
                tun_name = %config.tun.name,
                "TUN mode requested; interface management is scaffolded but packet forwarding is not enabled yet"
            );
        }
        let normalized = Arc::new(
            NormalizedConfig::try_from(&config)
                .expect("core config validation should succeed before engine starts"),
        );
        let fake_ip_state = FakeIpState::from_config(&config.dns.fake_ip);
        Self {
            config,
            normalized,
            metrics,
            runtime: Arc::new(RuntimeSubstrate::new()),
            sessions: Arc::new(Mutex::new(SessionRegistry::default())),
            fake_ip_state: Arc::new(Mutex::new(fake_ip_state)),
        }
    }

    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "service": self.config.service_name,
            "scenario_id": self.config.scenario_id,
            "tun_enabled": self.config.tun.enabled,
            "tun_host_mode": self.config.tun.host_mode,
            "upstream_mode": self.config.upstream.mode,
            "experiment": self.config.experiment,
            "listeners": {
                "socks": self.config.listeners.socks_addr,
                "dns": self.config.listeners.dns_addr,
                "metrics": self.config.listeners.metrics_addr,
                "packet": self.config.listeners.packet_addr,
            }
        })
    }

    pub fn begin_session(&self, ingress: IngressKind, meta: SessionMeta) -> SessionContext {
        let session_id = {
            let mut registry = self.sessions.lock();
            let id = registry.start_session(meta.clone());
            registry.set_state(id, SessionState::Classified);
            self.metrics.record_session_started(&meta);
            self.metrics.set_active_sessions(registry.snapshot().active_sessions);
            id
        };
        SessionContext {
            session_id,
            ingress,
            protocol: meta.protocol,
            client_peer: meta.client_peer,
            requested_target: meta.requested_target,
            effective_target: meta.effective_target,
            route_labels: meta.route_labels,
            started_at: Utc::now(),
        }
    }

    pub fn close_session(&self, session_id: Uuid, reason: TerminationReason) {
        let mut registry = self.sessions.lock();
        let labels = registry
            .labels_for(session_id)
            .unwrap_or_else(|| RouteLabels::new("unknown", "unknown"));
        registry.set_state(session_id, SessionState::Closed);
        registry.finish_session(session_id);
        self.metrics.record_session_closed(reason, &labels);
        self.metrics.set_active_sessions(registry.snapshot().active_sessions);
    }

    pub fn resolve_route(&self, destination: &Destination, protocol: &str) -> ResolvedRoute {
        let destination = self.restore_fake_ip_destination(destination);
        for rule in &self.normalized.compiled_routes {
            if compiled_route_rule_matches(rule, &destination, protocol) {
                return resolved_route_for_action(&self.config.upstream, rule.action);
            }
        }
        ResolvedRoute {
            route_labels: RouteLabels::new("proxy", self.normalized.upstream_mode.as_str()),
            upstream: self.config.upstream.clone(),
        }
    }

    pub fn restore_fake_ip_destination(&self, destination: &Destination) -> Destination {
        let host = {
            let mut state = self.fake_ip_state.lock();
            destination
                .host
                .parse::<Ipv4Addr>()
                .ok()
                .and_then(|ip| state.lookup_domain_by_ipv4(ip))
                .or_else(|| {
                    destination
                        .host
                        .parse::<Ipv6Addr>()
                        .ok()
                        .and_then(|ip| state.lookup_domain_by_ipv6(ip))
                })
                .unwrap_or_else(|| destination.host.clone())
        };
        Destination {
            host,
            port: destination.port,
        }
    }

    pub fn lookup_or_allocate_fake_ip(&self, domain: &str) -> Option<Ipv4Addr> {
        self.lookup_or_allocate_fake_ip_v4_with_ttl(domain, self.config.dns.ttl_seconds)
    }

    pub fn lookup_or_allocate_fake_ip_with_ttl(
        &self,
        domain: &str,
        ttl_seconds: Option<u64>,
    ) -> Option<Ipv4Addr> {
        self.lookup_or_allocate_fake_ip_v4_with_ttl(domain, ttl_seconds)
    }

    pub fn lookup_or_allocate_fake_ip_v4(&self, domain: &str) -> Option<Ipv4Addr> {
        self.lookup_or_allocate_fake_ip_v4_with_ttl(domain, self.config.dns.ttl_seconds)
    }

    pub fn lookup_or_allocate_fake_ip_v4_with_ttl(
        &self,
        domain: &str,
        ttl_seconds: Option<u64>,
    ) -> Option<Ipv4Addr> {
        let normalized = normalize_fake_ip_domain(domain)?;
        let mut state = self.fake_ip_state.lock();
        state.lookup_or_allocate_v4(&normalized, ttl_seconds)
    }

    pub fn lookup_or_allocate_fake_ip_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        self.lookup_or_allocate_fake_ip_v6_with_ttl(domain, self.config.dns.ttl_seconds)
    }

    pub fn lookup_or_allocate_fake_ip_v6_with_ttl(
        &self,
        domain: &str,
        ttl_seconds: Option<u64>,
    ) -> Option<Ipv6Addr> {
        let normalized = normalize_fake_ip_domain(domain)?;
        let mut state = self.fake_ip_state.lock();
        state.lookup_or_allocate_v6(&normalized, ttl_seconds)
    }
}

impl FakeIpState {
    fn from_config(config: &DnsFakeIpConfig) -> Self {
        if !config.enabled {
            return Self::default();
        }
        let (range_start, prefix_len) =
            parse_ipv4_cidr(config.range.as_deref().unwrap_or("198.18.0.0/15"))
                .unwrap_or((u32::from(Ipv4Addr::new(198, 18, 0, 0)), 15));
        let host_bits = 32u32.saturating_sub(u32::from(prefix_len));
        let range_size = if host_bits == 0 {
            1
        } else {
            1u32.checked_shl(host_bits).unwrap_or(1)
        };
        let (range_start_v6, prefix_len_v6) =
            parse_ipv6_cidr(config.range_v6.as_deref().unwrap_or("fd00:198:18::/48"))
                .unwrap_or((u128::from_be_bytes(Ipv6Addr::new(0xfd00, 0x198, 0x18, 0, 0, 0, 0, 0).octets()), 48));
        let host_bits_v6 = 128u32.saturating_sub(u32::from(prefix_len_v6));
        let alloc_bits_v6 = host_bits_v6.min(16);
        let range_size_v6 = if alloc_bits_v6 == 0 {
            1
        } else {
            1u32.checked_shl(alloc_bits_v6).unwrap_or(1)
        };
        Self {
            enabled: true,
            v4: FakeIpPoolV4 {
                range_start,
                range_size: range_size.max(2),
                next_offset: 1,
                default_ttl: Duration::from_secs(30),
                forward: HashMap::new(),
                reverse: HashMap::new(),
            },
            v6: FakeIpPoolV6 {
                range_start: range_start_v6,
                range_size: range_size_v6.max(2),
                next_offset: 1,
                default_ttl: Duration::from_secs(30),
                forward: HashMap::new(),
                reverse: HashMap::new(),
            },
        }
    }

    fn lookup_or_allocate_v4(&mut self, domain: &str, ttl_seconds: Option<u64>) -> Option<Ipv4Addr> {
        if !self.enabled {
            return None;
        }
        self.v4.lookup_or_allocate(domain, ttl_seconds)
    }

    fn lookup_or_allocate_v6(
        &mut self,
        domain: &str,
        ttl_seconds: Option<u64>,
    ) -> Option<Ipv6Addr> {
        if !self.enabled {
            return None;
        }
        self.v6.lookup_or_allocate(domain, ttl_seconds)
    }

    fn lookup_domain_by_ipv4(&mut self, ip: Ipv4Addr) -> Option<String> {
        self.v4.lookup_domain_by_ip(ip)
    }

    fn lookup_domain_by_ipv6(&mut self, ip: Ipv6Addr) -> Option<String> {
        self.v6.lookup_domain_by_ip(ip)
    }
}

impl FakeIpPoolV4 {
    fn lookup_or_allocate(&mut self, domain: &str, ttl_seconds: Option<u64>) -> Option<Ipv4Addr> {
        let now = Instant::now();
        self.sweep_expired(now);
        let ttl = Duration::from_secs(ttl_seconds.unwrap_or(self.default_ttl.as_secs()).max(1));
        if let Some(lease) = self.forward.get_mut(domain) {
            lease.expires_at = now + ttl;
            lease.last_used_at = now;
            return Some(lease.ip);
        }
        let capacity = self.range_size.saturating_sub(2);
        if capacity == 0 {
            return None;
        }
        for _ in 0..capacity {
            let offset = self.next_offset;
            self.next_offset += 1;
            if self.next_offset >= self.range_size.saturating_sub(1) {
                self.next_offset = 1;
            }
            let ip = Ipv4Addr::from(self.range_start.saturating_add(offset));
            if self.reverse.contains_key(&ip) {
                continue;
            }
            self.forward.insert(
                domain.to_string(),
                FakeIpLease {
                    ip,
                    expires_at: now + ttl,
                    last_used_at: now,
                },
            );
            self.reverse.insert(ip, domain.to_string());
            return Some(ip);
        }
        self.evict_oldest();
        self.lookup_or_allocate(domain, ttl_seconds)
    }

    fn lookup_domain_by_ip(&mut self, ip: Ipv4Addr) -> Option<String> {
        let now = Instant::now();
        self.sweep_expired(now);
        let domain = self.reverse.get(&ip)?.clone();
        if let Some(lease) = self.forward.get_mut(&domain) {
            lease.last_used_at = now;
            return Some(domain);
        }
        self.reverse.remove(&ip);
        None
    }

    fn sweep_expired(&mut self, now: Instant) {
        let expired = self
            .forward
            .iter()
            .filter_map(|(domain, lease)| (lease.expires_at <= now).then_some((domain.clone(), lease.ip)))
            .collect::<Vec<_>>();
        for (domain, ip) in expired {
            self.forward.remove(&domain);
            self.reverse.remove(&ip);
        }
    }

    fn evict_oldest(&mut self) {
        let Some((domain, ip)) = self
            .forward
            .iter()
            .min_by_key(|(_, lease)| lease.last_used_at)
            .map(|(domain, lease)| (domain.clone(), lease.ip))
        else {
            return;
        };
        self.forward.remove(&domain);
        self.reverse.remove(&ip);
    }
}

impl FakeIpPoolV6 {
    fn lookup_or_allocate(&mut self, domain: &str, ttl_seconds: Option<u64>) -> Option<Ipv6Addr> {
        let now = Instant::now();
        self.sweep_expired(now);
        let ttl = Duration::from_secs(ttl_seconds.unwrap_or(self.default_ttl.as_secs()).max(1));
        if let Some(lease) = self.forward.get_mut(domain) {
            lease.expires_at = now + ttl;
            lease.last_used_at = now;
            return Some(lease.ip);
        }
        let capacity = self.range_size.saturating_sub(2);
        if capacity == 0 {
            return None;
        }
        for _ in 0..capacity {
            let offset = self.next_offset;
            self.next_offset += 1;
            if self.next_offset >= self.range_size.saturating_sub(1) {
                self.next_offset = 1;
            }
            let ip = Ipv6Addr::from((self.range_start.saturating_add(u128::from(offset))).to_be_bytes());
            if self.reverse.contains_key(&ip) {
                continue;
            }
            self.forward.insert(
                domain.to_string(),
                FakeIpLease {
                    ip,
                    expires_at: now + ttl,
                    last_used_at: now,
                },
            );
            self.reverse.insert(ip, domain.to_string());
            return Some(ip);
        }
        self.evict_oldest();
        self.lookup_or_allocate(domain, ttl_seconds)
    }

    fn lookup_domain_by_ip(&mut self, ip: Ipv6Addr) -> Option<String> {
        let now = Instant::now();
        self.sweep_expired(now);
        let domain = self.reverse.get(&ip)?.clone();
        if let Some(lease) = self.forward.get_mut(&domain) {
            lease.last_used_at = now;
            return Some(domain);
        }
        self.reverse.remove(&ip);
        None
    }

    fn sweep_expired(&mut self, now: Instant) {
        let expired = self
            .forward
            .iter()
            .filter_map(|(domain, lease)| (lease.expires_at <= now).then_some((domain.clone(), lease.ip)))
            .collect::<Vec<_>>();
        for (domain, ip) in expired {
            self.forward.remove(&domain);
            self.reverse.remove(&ip);
        }
    }

    fn evict_oldest(&mut self) {
        let Some((domain, ip)) = self
            .forward
            .iter()
            .min_by_key(|(_, lease)| lease.last_used_at)
            .map(|(domain, lease)| (domain.clone(), lease.ip))
        else {
            return;
        };
        self.forward.remove(&domain);
        self.reverse.remove(&ip);
    }
}

impl TryFrom<&CoreConfig> for NormalizedConfig {
    type Error = anyhow::Error;

    fn try_from(config: &CoreConfig) -> Result<Self> {
        validate_upstream_config(&config.upstream)?;
        validate_dns_config(&config.dns)?;
        Ok(Self {
            upstream_mode: UpstreamMode::try_from(config.upstream.mode.as_str())?,
            dns_strategy: DnsStrategy::try_from(config.dns.strategy.as_str())?,
            compiled_routes: config
                .routes
                .iter()
                .map(CompiledRouteRule::try_from)
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl TryFrom<&RouteRule> for CompiledRouteRule {
    type Error = anyhow::Error;

    fn try_from(rule: &RouteRule) -> Result<Self> {
        Ok(Self {
            action: RouteAction::from(rule.action.as_str()),
            matcher: compile_route_matcher(&rule.r#match)?,
        })
    }
}

fn validate_upstream_config(upstream: &UpstreamConfig) -> Result<()> {
    match UpstreamMode::try_from(upstream.mode.as_str())? {
        UpstreamMode::Direct | UpstreamMode::Reject => Ok(()),
        UpstreamMode::Socks5 | UpstreamMode::HttpConnect => {
            if upstream.address.is_none() {
                bail!("{} upstream requires address", upstream.mode);
            }
            Ok(())
        }
        UpstreamMode::Trojan => {
            let node = upstream
                .node
                .as_ref()
                .ok_or_else(|| anyhow!("trojan upstream requires node config"))?;
            if node.sni.as_deref().unwrap_or(&node.server).is_empty() {
                bail!("trojan upstream requires server or sni");
            }
            Ok(())
        }
        UpstreamMode::Shadowsocks => {
            let node = upstream
                .node
                .as_ref()
                .ok_or_else(|| anyhow!("ss upstream requires node config"))?;
            if node.cipher.is_none() {
                bail!("ss upstream requires cipher");
            }
            Ok(())
        }
    }
}

fn validate_dns_config(config: &DnsConfig) -> Result<()> {
    let _ = DnsStrategy::try_from(config.strategy.as_str())?;
    if !config.servers.is_empty() {
        for server in &config.servers {
            let kind = if server.kind.is_empty() {
                dns_server_kind_from_value(server.address.as_deref().unwrap_or("udp"))
            } else {
                server.kind.clone()
            };
            match kind.as_str() {
                "system" => {}
                "udp" | "tcp" => {
                    if server.address.is_none() {
                        bail!("dns server {} requires address", server.tag);
                    }
                }
                "dot" | "doh" => {
                    let address = server.address.as_deref().ok_or_else(|| {
                        anyhow!("dns server {} requires address", server.tag)
                    })?;
                    if kind == "doh" {
                        reqwest::Url::parse(address)
                            .map_err(|err| anyhow!("invalid doh url for {}: {err}", server.tag))?;
                    }
                }
                other => bail!("unsupported dns server type {other}"),
            }
        }
    }
    Ok(())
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

fn compile_route_matcher(matcher: &str) -> Result<CompiledRouteMatcher> {
    let matcher = matcher.trim();
    if matcher.eq_ignore_ascii_case("match-all") || matcher.eq_ignore_ascii_case("match") {
        return Ok(CompiledRouteMatcher::MatchAll);
    }
    if let Some(predicates) = parse_route_predicates(matcher) {
        return Ok(CompiledRouteMatcher::Predicates(
            predicates
                .iter()
                .map(|predicate| compile_route_predicate(predicate))
                .collect::<Result<Vec<_>>>()?,
        ));
    }
    Ok(CompiledRouteMatcher::Legacy(matcher.to_string()))
}

fn parse_route_predicates(matcher: &str) -> Option<Vec<String>> {
    let predicates = matcher
        .split([',', ';'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    predicates
        .iter()
        .all(|predicate| predicate.contains('='))
        .then_some(predicates)
}

fn compile_route_predicate(predicate: &str) -> Result<RoutePredicate> {
    let Some((key, raw_value)) = predicate.split_once('=') else {
        bail!("invalid route predicate {predicate}");
    };
    let key = key.trim().to_ascii_lowercase();
    let value = raw_value.trim().to_string();
    match key.as_str() {
        "match" if value.eq_ignore_ascii_case("all") => Ok(RoutePredicate::MatchAll),
        "protocol" | "network" => Ok(RoutePredicate::Protocol(value)),
        "domain" => Ok(RoutePredicate::Domain(value)),
        "domain_suffix" => Ok(RoutePredicate::DomainSuffix(value.to_ascii_lowercase())),
        "domain_keyword" => Ok(RoutePredicate::DomainKeyword(value.to_ascii_lowercase())),
        "port" => Ok(RoutePredicate::Port(
            value.parse::<u16>().map_err(|_| anyhow!("invalid route port {value}"))?,
        )),
        "port_range" => {
            let Some((start, end)) = value.split_once('-') else {
                bail!("invalid route port_range {value}");
            };
            Ok(RoutePredicate::PortRange(
                start.parse::<u16>()
                    .map_err(|_| anyhow!("invalid port range start {start}"))?,
                end.parse::<u16>()
                    .map_err(|_| anyhow!("invalid port range end {end}"))?,
            ))
        }
        "ip" => Ok(RoutePredicate::Ip(value)),
        "ip_cidr" => Ok(RoutePredicate::IpCidr(value)),
        _ => bail!("unsupported route predicate key {key}"),
    }
}

fn compiled_route_rule_matches(
    rule: &CompiledRouteRule,
    destination: &Destination,
    protocol: &str,
) -> bool {
    match &rule.matcher {
        CompiledRouteMatcher::MatchAll => true,
        CompiledRouteMatcher::Predicates(predicates) => predicates
            .iter()
            .all(|predicate| compiled_route_predicate_matches(predicate, destination, protocol)),
        CompiledRouteMatcher::Legacy(matcher) => {
            route_legacy_matcher_matches(matcher, destination, protocol)
        }
    }
}

fn compiled_route_predicate_matches(
    predicate: &RoutePredicate,
    destination: &Destination,
    protocol: &str,
) -> bool {
    match predicate {
        RoutePredicate::MatchAll => true,
        RoutePredicate::Protocol(expected) => protocol.eq_ignore_ascii_case(expected),
        RoutePredicate::Domain(expected) => destination.host.eq_ignore_ascii_case(expected),
        RoutePredicate::DomainSuffix(expected) => {
            destination.host.to_ascii_lowercase().ends_with(expected)
        }
        RoutePredicate::DomainKeyword(expected) => {
            destination.host.to_ascii_lowercase().contains(expected)
        }
        RoutePredicate::Port(expected) => destination.port == *expected,
        RoutePredicate::PortRange(start, end) => (*start..=*end).contains(&destination.port),
        RoutePredicate::Ip(expected) => destination.host == *expected,
        RoutePredicate::IpCidr(cidr) => destination
            .host
            .parse::<IpAddr>()
            .ok()
            .is_some_and(|ip| ip_in_cidr(ip, cidr)),
    }
}

fn route_legacy_matcher_matches(
    matcher: &str,
    destination: &Destination,
    protocol: &str,
) -> bool {
    let matcher = matcher.trim().to_ascii_lowercase();
    if let Some(value) = matcher.strip_prefix("domain-suffix:") {
        return destination.host.to_ascii_lowercase().ends_with(value);
    }
    if let Some(value) = matcher.strip_prefix("domain:") {
        return destination.host.eq_ignore_ascii_case(value);
    }
    if let Some(value) = matcher.strip_prefix("port:") {
        return value.parse::<u16>().ok() == Some(destination.port);
    }
    if let Some(value) = matcher.strip_prefix("protocol:") {
        return protocol.eq_ignore_ascii_case(value);
    }
    false
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((network, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match (ip, network.parse::<IpAddr>()) {
        (IpAddr::V4(ip), Ok(IpAddr::V4(network))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            (u32::from(ip) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(ip), Ok(IpAddr::V6(network))) if prefix <= 128 => {
            let ip = u128::from_be_bytes(ip.octets());
            let network = u128::from_be_bytes(network.octets());
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            (ip & mask) == (network & mask)
        }
        _ => false,
    }
}

fn parse_ipv4_cidr(input: &str) -> Option<(u32, u8)> {
    let (network, prefix) = input.split_once('/')?;
    let network = network.parse::<Ipv4Addr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    (prefix <= 32).then_some((u32::from(network), prefix))
}

fn parse_ipv6_cidr(input: &str) -> Option<(u128, u8)> {
    let (network, prefix) = input.split_once('/')?;
    let network = network.parse::<Ipv6Addr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    (prefix <= 128).then_some((u128::from_be_bytes(network.octets()), prefix))
}

fn normalize_fake_ip_domain(domain: &str) -> Option<String> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    (!normalized.is_empty()
        && normalized
            .chars()
            .any(|ch| ch.is_ascii_alphabetic() || ch == '-'))
    .then_some(normalized)
}

fn resolved_route_for_action(upstream: &UpstreamConfig, action: RouteAction) -> ResolvedRoute {
    match action {
        RouteAction::Direct => ResolvedRoute {
            route_labels: RouteLabels::new("direct", "direct"),
            upstream: UpstreamConfig {
                mode: "direct".to_string(),
                address: None,
                node: None,
            },
        },
        RouteAction::Reject => ResolvedRoute {
            route_labels: RouteLabels::new("reject", "reject"),
            upstream: UpstreamConfig {
                mode: "reject".to_string(),
                address: None,
                node: None,
            },
        },
        RouteAction::Proxy => ResolvedRoute {
            route_labels: RouteLabels::new("proxy", upstream.mode.clone()),
            upstream: upstream.clone(),
        },
    }
}

fn default_true() -> bool {
    true
}

fn default_dns_strategy() -> String {
    "system_first".to_string()
}

pub fn dns_upstream_candidates(config: &DnsConfig) -> Vec<String> {
    let mut upstreams = Vec::new();
    let proxy_dns = matches!(config.mode.as_str(), "proxy_udp" | "proxy_tcp" | "fallback");
    let prefer_system = config.policy.prefer_system_resolvers || config.prefer_system_resolvers;
    let skip_private = config.policy.skip_private_resolvers_when_proxying;
    if prefer_system {
        if let Ok((resolver_config, _)) = read_system_conf() {
            for nameserver in resolver_config.name_servers() {
                let addr = nameserver.socket_addr;
                if !config.ipv6 && addr.is_ipv6() {
                    continue;
                }
                if proxy_dns && skip_private && socket_addr_is_privateish(addr) {
                    continue;
                }
                upstreams.push(addr.to_string());
            }
        }
    }
    if !config.servers.is_empty() {
        for server in &config.servers {
            if let Some(address) = &server.address {
                upstreams.push(address.clone());
            } else if server.kind == "system" {
                upstreams.push("system".to_string());
            }
        }
    }
    if !config.upstream.trim().is_empty() {
        upstreams.push(config.upstream.clone());
    }
    if config.policy.fallback_enabled || !config.fallback_upstreams.is_empty() {
        upstreams.extend(config.policy.fallback_servers.iter().cloned());
        upstreams.extend(config.fallback_upstreams.iter().cloned());
    }
    upstreams.sort();
    upstreams.dedup();
    upstreams
}

fn socket_addr_is_privateish(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => {
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()
        }
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

pub async fn read_destination(stream: &mut TcpStream, atyp: u8) -> Result<Destination> {
    let host = match atyp {
        1 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            IpAddr::V4(Ipv4Addr::from(addr)).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            stream.read_exact(&mut host).await?;
            String::from_utf8(host)?
        }
        4 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            IpAddr::from(addr).to_string()
        }
        _ => bail!("unsupported address type {}", atyp),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(Destination {
        host,
        port: u16::from_be_bytes(port),
    })
}

pub async fn send_socks_reply(stream: &mut TcpStream, code: u8, addr: &SocketAddr) -> Result<()> {
    match addr.ip() {
        IpAddr::V4(ip) => {
            let mut reply = vec![5, code, 0, 1];
            reply.extend_from_slice(&ip.octets());
            reply.extend_from_slice(&addr.port().to_be_bytes());
            stream.write_all(&reply).await?;
        }
        IpAddr::V6(ip) => {
            let mut reply = vec![5, code, 0, 4];
            reply.extend_from_slice(&ip.octets());
            reply.extend_from_slice(&addr.port().to_be_bytes());
            stream.write_all(&reply).await?;
        }
    }
    Ok(())
}

pub async fn connect_via_upstream(
    upstream: &UpstreamConfig,
    destination: &Destination,
) -> Result<BoxedProxyStream> {
    let runtime = RuntimeSubstrate::new();
    connect_via_upstream_with_runtime(&runtime, upstream, destination).await
}

pub async fn connect_via_upstream_with_runtime(
    runtime: &RuntimeSubstrate,
    upstream: &UpstreamConfig,
    destination: &Destination,
) -> Result<BoxedProxyStream> {
    protocol_executor::connect_tcp_via_upstream(runtime, upstream, destination).await
}

pub async fn connect_udp_via_upstream(
    upstream: &UpstreamConfig,
    destination: Option<&Destination>,
) -> Result<UdpUpstreamTransport> {
    let runtime = RuntimeSubstrate::new();
    connect_udp_via_upstream_with_runtime(&runtime, upstream, destination).await
}

pub async fn connect_udp_via_upstream_with_runtime(
    runtime: &RuntimeSubstrate,
    upstream: &UpstreamConfig,
    destination: Option<&Destination>,
) -> Result<UdpUpstreamTransport> {
    protocol_executor::connect_udp_via_upstream(runtime, upstream, destination).await
}

pub fn parse_destination(input: &str) -> Result<Destination> {
    let mut parts = input.rsplitn(2, ':');
    let port = parts
        .next()
        .ok_or_else(|| anyhow!("missing port in destination {input}"))?
        .parse::<u16>()
        .map_err(|_| anyhow!("invalid port in destination {input}"))?;
    let host = parts
        .next()
        .ok_or_else(|| anyhow!("missing host in destination {input}"))?;
    Ok(Destination {
        host: host.trim_matches(['[', ']']).to_string(),
        port,
    })
}

pub(crate) fn build_tls_connector_for_skip_verify(skip_cert_verify: bool) -> Result<TlsConnector> {
    ensure_rustls_crypto_provider();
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

fn ensure_rustls_crypto_provider() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        let _ = ring::default_provider().install_default();
    });
}

pub fn build_shadowsocks_server_config(
    node: &ProxyNodeConfig,
    method: CipherKind,
) -> Result<ShadowsocksServerConfig> {
    let server_addr: ShadowsocksServerAddr = format!("{}:{}", node.server, node.port)
        .parse()
        .map_err(|_| {
            anyhow!(
                "invalid shadowsocks server address {}:{}",
                node.server,
                node.port
            )
        })?;
    ShadowsocksServerConfig::new(server_addr, node.password.clone(), method)
        .map_err(|err| anyhow!("invalid shadowsocks server config: {err}"))
}

pub fn destination_to_shadowsocks_address(destination: &Destination) -> ShadowsocksAddress {
    destination
        .host
        .parse::<IpAddr>()
        .map(|ip| ShadowsocksAddress::from(SocketAddr::new(ip, destination.port)))
        .unwrap_or_else(|_| ShadowsocksAddress::from((destination.host.clone(), destination.port)))
}

pub(crate) fn format_socket_target(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn parse_shadowsocks_cipher(node: &ProxyNodeConfig) -> Result<CipherKind> {
    let cipher = node
        .cipher
        .as_deref()
        .ok_or_else(|| anyhow!("ss upstream requires cipher"))?;
    cipher
        .parse::<CipherKind>()
        .map_err(|_| anyhow!("unsupported shadowsocks cipher {cipher}"))
}

pub(crate) fn build_trojan_request(password_hash: &str, command: u8, destination: &Destination) -> Vec<u8> {
    let mut request = Vec::with_capacity(80 + destination.host.len());
    request.extend_from_slice(password_hash.as_bytes());
    request.extend_from_slice(b"\r\n");
    request.push(command);
    request.extend_from_slice(&encode_socks_addr(destination));
    request.extend_from_slice(b"\r\n");
    request
}

async fn normalize_trojan_destination(destination: &Destination) -> Result<Destination> {
    let resolved = resolve_destination(destination).await?;
    Ok(Destination {
        host: resolved.ip().to_string(),
        port: resolved.port(),
    })
}

pub fn build_trojan_udp_frame(destination: &Destination, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(encode_socks_addr(destination).len() + payload.len() + 4);
    frame.extend_from_slice(&encode_socks_addr(destination));
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(payload);
    frame
}

pub fn build_trojan_udp_handshake_packet(
    password_hash: &str,
    destination: &Destination,
    payload: &[u8],
) -> Vec<u8> {
    let frame = build_trojan_udp_frame(destination, payload);
    let mut packet = Vec::with_capacity(
        password_hash.len() + encode_socks_addr(destination).len() * 2 + payload.len() + 9,
    );
    packet.extend_from_slice(password_hash.as_bytes());
    packet.extend_from_slice(b"\r\n");
    packet.push(0x03);
    packet.extend_from_slice(&encode_socks_addr(destination));
    packet.extend_from_slice(b"\r\n");
    packet.extend_from_slice(&frame);
    packet
}

pub async fn read_trojan_udp_frame<R>(reader: &mut R) -> Result<(Destination, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    let destination = match atyp[0] {
        1 => {
            let mut addr = [0u8; 4];
            reader.read_exact(&mut addr).await?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            Destination {
                host: IpAddr::V4(Ipv4Addr::from(addr)).to_string(),
                port: u16::from_be_bytes(port),
            }
        }
        3 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            reader.read_exact(&mut host).await?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            Destination {
                host: String::from_utf8(host)?,
                port: u16::from_be_bytes(port),
            }
        }
        4 => {
            let mut addr = [0u8; 16];
            reader.read_exact(&mut addr).await?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            Destination {
                host: IpAddr::from(addr).to_string(),
                port: u16::from_be_bytes(port),
            }
        }
        other => bail!("unsupported trojan udp atyp {}", other),
    };
    let mut len = [0u8; 2];
    reader.read_exact(&mut len).await?;
    let payload_len = u16::from_be_bytes(len) as usize;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        bail!("invalid trojan udp frame terminator");
    }
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    Ok((destination, payload))
}

pub(crate) fn encode_socks_addr(destination: &Destination) -> Vec<u8> {
    if let Ok(ip) = destination.host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(ip) => {
                let mut out = vec![0x01];
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&destination.port.to_be_bytes());
                out
            }
            IpAddr::V6(ip) => {
                let mut out = vec![0x04];
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&destination.port.to_be_bytes());
                out
            }
        }
    } else {
        let host = destination.host.as_bytes();
        let mut out = vec![0x03, host.len() as u8];
        out.extend_from_slice(host);
        out.extend_from_slice(&destination.port.to_be_bytes());
        out
    }
}

pub async fn consume_socks_bound_addr(stream: &mut TcpStream, atyp: u8) -> Result<()> {
    match atyp {
        1 => {
            let mut discard = [0u8; 6];
            stream.read_exact(&mut discard).await?;
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut discard = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut discard).await?;
        }
        4 => {
            let mut discard = [0u8; 18];
            stream.read_exact(&mut discard).await?;
        }
        _ => bail!("unsupported socks address type {}", atyp),
    }
    Ok(())
}

pub fn parse_socks5_udp_packet(packet: &[u8]) -> Result<(Destination, &[u8])> {
    if packet.len() < 10 || packet[2] != 0 {
        bail!("invalid socks5 udp packet");
    }
    let atyp = packet[3];
    let mut offset = 4;
    let host = match atyp {
        1 => {
            let bytes: [u8; 4] = packet[offset..offset + 4].try_into()?;
            offset += 4;
            IpAddr::V4(Ipv4Addr::from(bytes)).to_string()
        }
        3 => {
            let len = packet[offset] as usize;
            offset += 1;
            let host = String::from_utf8(packet[offset..offset + len].to_vec())?;
            offset += len;
            host
        }
        4 => {
            let bytes: [u8; 16] = packet[offset..offset + 16].try_into()?;
            offset += 16;
            IpAddr::from(bytes).to_string()
        }
        _ => bail!("unsupported udp atyp {}", atyp),
    };
    let port = u16::from_be_bytes(packet[offset..offset + 2].try_into()?);
    offset += 2;
    Ok((Destination { host, port }, &packet[offset..]))
}

pub fn build_socks5_udp_packet(destination: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
    let mut packet = vec![0u8, 0u8, 0u8, 0x03];
    packet.push(destination.host.len() as u8);
    packet.extend_from_slice(destination.host.as_bytes());
    packet.extend_from_slice(&destination.port.to_be_bytes());
    packet.extend_from_slice(payload);
    Ok(packet)
}

pub async fn resolve_destination(destination: &Destination) -> Result<SocketAddr> {
    let mut resolved =
        tokio::net::lookup_host(format!("{}:{}", destination.host, destination.port)).await?;
    resolved.next().ok_or_else(|| {
        anyhow!(
            "failed to resolve {}:{}",
            destination.host,
            destination.port
        )
    })
}

pub fn rewrite_dns_id(packet: &[u8], id: u16) -> Result<Vec<u8>> {
    let mut cloned = packet.to_vec();
    cloned[..2].copy_from_slice(&id.to_be_bytes());
    Ok(cloned)
}

pub fn dns_ttl_seconds(packet: &[u8]) -> Option<u64> {
    let message = Message::from_vec(packet).ok()?;
    message
        .answers()
        .iter()
        .map(|answer| answer.ttl() as u64)
        .min()
        .or_else(|| {
            if message
                .queries()
                .first()
                .map(|query| query.query_type() == RecordType::A)
                .unwrap_or(false)
            {
                Some(30)
            } else {
                None
            }
        })
}

pub async fn relay_tcp_streams(
    state: &EngineState,
    session_id: Uuid,
    route_labels: &RouteLabels,
    stream: &mut TcpStream,
    outbound: &mut BoxedProxyStream,
    protocol: &str,
) -> Result<()> {
    let (from_client, from_upstream) = copy_bidirectional(stream, outbound).await?;
    state
        .metrics
        .record_flow_bytes(protocol, "ingress", route_labels, from_client);
    state
        .metrics
        .record_flow_bytes(protocol, "egress", route_labels, from_upstream);
    state.metrics.record_pipeline(
        PipelineStage::EgressTx,
        protocol,
        route_labels,
        from_upstream,
        0.1,
        None,
    );
    state.close_session(session_id, TerminationReason::Normal);
    Ok(())
}

pub fn record_tcp_connect_start(
    state: &EngineState,
    protocol: &str,
    route_labels: &RouteLabels,
) {
    state.metrics.record_pipeline(
        PipelineStage::IngressRx,
        protocol,
        route_labels,
        0,
        0.1,
        None,
    );
    state.metrics.record_pipeline(
        PipelineStage::Classify,
        protocol,
        route_labels,
        0,
        0.1,
        None,
    );
    state.metrics.record_pipeline(
        PipelineStage::RouteMatch,
        protocol,
        route_labels,
        0,
        0.1,
        None,
    );
}

pub fn mark_connected(state: &EngineState, session_id: Uuid) {
    let mut registry = state.sessions.lock();
    registry.set_state(session_id, SessionState::Connected);
    registry.set_state(session_id, SessionState::Active);
    state
        .metrics
        .set_active_sessions(registry.snapshot().active_sessions);
}

pub fn cache_dns_response(
    cache: &Cache<String, CachedDnsResponse>,
    key: String,
    response: Vec<u8>,
    ttl_seconds: u64,
) {
    cache.insert(
        key,
        CachedDnsResponse {
            response,
            ttl: Duration::from_secs(ttl_seconds.max(1)),
        },
    );
}

pub fn fetch_cached_dns_response(
    cache: &Cache<String, CachedDnsResponse>,
    key: &str,
) -> Option<CachedDnsResponse> {
    cache.get(key)
}

pub fn log_startup(state: &EngineState) {
    info!(
        service = %state.config.service_name,
        scenario_id = %state.config.scenario_id,
        workload = ?state.config.experiment.workload,
        parameter_set = ?state.config.experiment.parameter_set,
        "engine state initialized"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use shadowsocks::ProxyListener;
    use shadowsocks::config::ServerType;
    use shadowsocks::context::Context as ShadowsocksContext;
    use shadowsocks::crypto::CipherKind;
    use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
    use shadowsocks::relay::tcprelay::utils::{copy_from_encrypted, copy_to_encrypted};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn trojan_request_contains_password_hash_and_target_addr() {
        let destination = Destination {
            host: "example.com".to_string(),
            port: 443,
        };
        let request = build_trojan_request("deadbeef", 0x01, &destination);
        assert!(request.starts_with(b"deadbeef\r\n\x01"));
        assert!(request.ends_with(b"\r\n"));
        assert!(
            request
                .windows("example.com".len())
                .any(|w| w == b"example.com")
        );
    }

    #[test]
    fn parses_supported_shadowsocks_cipher() {
        let node = ProxyNodeConfig {
            protocol: "ss".to_string(),
            server: "127.0.0.1".to_string(),
            port: 8388,
            password: "secret".to_string(),
            cipher: Some("aes-128-gcm".to_string()),
            sni: None,
            skip_cert_verify: false,
        };
        let cipher = parse_shadowsocks_cipher(&node).expect("cipher should parse");
        assert_eq!(cipher, CipherKind::AES_128_GCM);
    }

    #[test]
    fn normalized_config_rejects_missing_ss_cipher() {
        let config = CoreConfig {
            upstream: UpstreamConfig {
                mode: "ss".to_string(),
                address: None,
                node: Some(ProxyNodeConfig {
                    protocol: "ss".to_string(),
                    server: "127.0.0.1".to_string(),
                    port: 8388,
                    password: "secret".to_string(),
                    cipher: None,
                    sni: None,
                    skip_cert_verify: false,
                }),
            },
            ..CoreConfig::default()
        };
        assert!(NormalizedConfig::try_from(&config).is_err());
    }

    #[test]
    fn normalized_config_compiles_routes() {
        let config = CoreConfig {
            routes: vec![RouteRule {
                action: "direct".to_string(),
                r#match: "protocol=tcp,domain_suffix=example.com,port=443".to_string(),
            }],
            ..CoreConfig::default()
        };
        let normalized = NormalizedConfig::try_from(&config).expect("normalized config");
        assert_eq!(normalized.compiled_routes.len(), 1);
        assert!(compiled_route_rule_matches(
            &normalized.compiled_routes[0],
            &Destination {
                host: "api.example.com".to_string(),
                port: 443,
            },
            "tcp"
        ));
    }

    #[test]
    fn dns_cache_roundtrip() {
        let cache = RuntimeSubstrate::build_dns_cache();
        cache_dns_response(&cache, "example".into(), vec![1, 2, 3], 30);
        let cached = fetch_cached_dns_response(&cache, "example").expect("cached");
        assert_eq!(cached.response, vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn shadowsocks_upstream_relays_tcp_payload() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
        let target_addr = target_listener.local_addr().expect("target addr");
        tokio::spawn(async move {
            let (mut socket, _) = target_listener.accept().await.expect("accept target");
            let mut buffer = [0u8; 128];
            let size = socket.read(&mut buffer).await.expect("read target");
            socket
                .write_all(&buffer[..size])
                .await
                .expect("write target");
        });

        let ss_addr: SocketAddr = "127.0.0.1:0".parse().expect("parse ss addr");
        let server_cfg = Arc::new(
            ShadowsocksServerConfig::new(ss_addr, "p$p", CipherKind::AES_128_GCM)
                .expect("ss server cfg"),
        );
        let ctx_server = ShadowsocksContext::new_shared(ServerType::Server);
        let listener = ProxyListener::bind(ctx_server, &server_cfg)
            .await
            .expect("bind ss listener");
        let listener_addr = listener.local_addr().expect("listener addr");
        let server_method = server_cfg.method();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accept ss");
                tokio::spawn(handle_ss_server_connection(server_method, stream));
            }
        });

        let destination = Destination {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
        };
        let upstream = UpstreamConfig {
            mode: "ss".to_string(),
            address: None,
            node: Some(ProxyNodeConfig {
                protocol: "ss".to_string(),
                server: listener_addr.ip().to_string(),
                port: listener_addr.port(),
                password: "p$p".to_string(),
                cipher: Some("aes-128-gcm".to_string()),
                sni: None,
                skip_cert_verify: false,
            }),
        };

        let mut upstream_stream = connect_via_upstream(&upstream, &destination)
            .await
            .expect("connect via ss");
        upstream_stream
            .write_all(b"ping")
            .await
            .expect("write upstream");
        upstream_stream.shutdown().await.expect("shutdown upstream");

        let mut response = Vec::new();
        upstream_stream
            .read_to_end(&mut response)
            .await
            .expect("read upstream");
        assert_eq!(response, b"ping");
    }

    #[tokio::test]
    async fn trojan_udp_frame_roundtrip() {
        let destination = Destination {
            host: "example.com".to_string(),
            port: 5353,
        };
        let payload = b"hello-udp";
        let frame = build_trojan_udp_frame(&destination, payload);
        let (mut writer, mut reader) = tokio::io::duplex(256);
        writer.write_all(&frame).await.expect("write frame");
        drop(writer);
        let (decoded_destination, decoded_payload) = read_trojan_udp_frame(&mut reader)
            .await
            .expect("decode frame");
        assert_eq!(decoded_destination.host, destination.host);
        assert_eq!(decoded_destination.port, destination.port);
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn trojan_udp_handshake_packet_includes_first_payload() {
        let destination = Destination {
            host: "1.2.3.4".to_string(),
            port: 9002,
        };
        let packet = build_trojan_udp_handshake_packet("deadbeef", &destination, b"ping");
        let expected_request = build_trojan_request("deadbeef", 0x03, &destination);
        let expected_frame = build_trojan_udp_frame(&destination, b"ping");
        assert!(packet.starts_with(&expected_request));
        assert!(packet.ends_with(&expected_frame));
    }

    #[test]
    fn resolve_route_honors_direct_reject_and_proxy() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "route-test").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                upstream: UpstreamConfig {
                    mode: "trojan".to_string(),
                    address: None,
                    node: Some(ProxyNodeConfig {
                        protocol: "trojan".to_string(),
                        server: "example.com".to_string(),
                        port: 443,
                        password: "secret".to_string(),
                        cipher: None,
                        sni: Some("example.com".to_string()),
                        skip_cert_verify: true,
                    }),
                },
                routes: vec![
                    RouteRule {
                        action: "direct".to_string(),
                        r#match: "domain-suffix:local.test".to_string(),
                    },
                    RouteRule {
                        action: "reject".to_string(),
                        r#match: "domain:blocked.test".to_string(),
                    },
                    RouteRule {
                        action: "proxy".to_string(),
                        r#match: "match-all".to_string(),
                    },
                ],
                ..CoreConfig::default()
            },
            metrics,
        );

        let direct = state.resolve_route(
            &Destination {
                host: "svc.local.test".to_string(),
                port: 443,
            },
            "tcp",
        );
        assert_eq!(direct.route_labels.route_decision, "direct");
        assert_eq!(direct.route_labels.upstream_mode, "direct");

        let reject = state.resolve_route(
            &Destination {
                host: "blocked.test".to_string(),
                port: 443,
            },
            "tcp",
        );
        assert_eq!(reject.route_labels.route_decision, "reject");
        assert_eq!(reject.route_labels.upstream_mode, "reject");

        let proxy = state.resolve_route(
            &Destination {
                host: "public.example".to_string(),
                port: 443,
            },
            "tcp",
        );
        assert_eq!(proxy.route_labels.route_decision, "proxy");
        assert_eq!(proxy.route_labels.upstream_mode, "trojan");
    }

    #[test]
    fn resolve_route_supports_composite_predicates_and_cidr() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "route-predicates").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                routes: vec![
                    RouteRule {
                        action: "direct".to_string(),
                        r#match: "protocol=dns,domain_suffix=internal.test".to_string(),
                    },
                    RouteRule {
                        action: "reject".to_string(),
                        r#match: "protocol=tcp,ip_cidr=10.0.0.0/8,port_range=1-1024".to_string(),
                    },
                ],
                ..CoreConfig::default()
            },
            metrics,
        );

        let direct = state.resolve_route(
            &Destination {
                host: "svc.internal.test".to_string(),
                port: 53,
            },
            "dns",
        );
        assert_eq!(direct.route_labels.route_decision, "direct");

        let reject = state.resolve_route(
            &Destination {
                host: "10.10.1.8".to_string(),
                port: 443,
            },
            "tcp",
        );
        assert_eq!(reject.route_labels.route_decision, "reject");

        let proxy = state.resolve_route(
            &Destination {
                host: "10.10.1.8".to_string(),
                port: 8443,
            },
            "tcp",
        );
        assert_eq!(proxy.route_labels.route_decision, "proxy");
    }

    #[test]
    fn fake_ip_allocation_roundtrip_restores_domain() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-test").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                dns: DnsConfig {
                    fake_ip: DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/15".to_string()),
                        range_v6: Some("fd00:198:18::/48".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        );

        let fake_ip = state
            .lookup_or_allocate_fake_ip("example.com")
            .expect("fake ip assigned");
        let restored = state.restore_fake_ip_destination(&Destination {
            host: fake_ip.to_string(),
            port: 443,
        });

        assert_eq!(restored.host, "example.com");
        assert_eq!(restored.port, 443);
    }

    #[test]
    fn fake_ip_capacity_evicts_oldest_mapping() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-evict").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                dns: DnsConfig {
                    fake_ip: DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/30".to_string()),
                        range_v6: Some("fd00:198:18::/126".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        );

        let first = state
            .lookup_or_allocate_fake_ip_with_ttl("first.example", Some(30))
            .expect("first fake ip");
        let second = state
            .lookup_or_allocate_fake_ip_with_ttl("second.example", Some(30))
            .expect("second fake ip");
        let third = state
            .lookup_or_allocate_fake_ip_with_ttl("third.example", Some(30))
            .expect("third fake ip");

        assert_ne!(first, second);
        assert!(third == first || third == second);

        let restored = state.restore_fake_ip_destination(&Destination {
            host: third.to_string(),
            port: 443,
        });
        assert_eq!(restored.host, "third.example");
    }

    #[test]
    fn fake_ip_ipv6_roundtrip_restores_domain() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-v6").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                dns: DnsConfig {
                    fake_ip: DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/15".to_string()),
                        range_v6: Some("fd00:198:18::/48".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        );

        let fake_ip = state
            .lookup_or_allocate_fake_ip_v6("example.com")
            .expect("fake ipv6 assigned");
        let restored = state.restore_fake_ip_destination(&Destination {
            host: fake_ip.to_string(),
            port: 443,
        });

        assert_eq!(restored.host, "example.com");
        assert_eq!(restored.port, 443);
        assert!(fake_ip.to_string().starts_with("fd00:198:18:"));
    }

    #[test]
    fn fake_ip_ipv6_expiry_reclaims_mapping() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-v6-ttl").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                dns: DnsConfig {
                    fake_ip: DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/15".to_string()),
                        range_v6: Some("fd00:198:18::/126".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        );

        let first = state
            .lookup_or_allocate_fake_ip_v6_with_ttl("expire.example", Some(1))
            .expect("first fake ipv6");
        std::thread::sleep(Duration::from_secs(2));
        let second = state
            .lookup_or_allocate_fake_ip_v6_with_ttl("fresh.example", Some(30))
            .expect("second fake ipv6");
        let restored_first = state.restore_fake_ip_destination(&Destination {
            host: first.to_string(),
            port: 443,
        });
        let restored_second = state.restore_fake_ip_destination(&Destination {
            host: second.to_string(),
            port: 443,
        });

        assert_eq!(restored_first.host, first.to_string());
        assert_eq!(restored_second.host, "fresh.example");
    }

    #[test]
    fn fake_ip_dual_stack_allocations_do_not_collide() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-dual").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                dns: DnsConfig {
                    fake_ip: DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/15".to_string()),
                        range_v6: Some("fd00:198:18::/48".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        );

        let fake_v4 = state
            .lookup_or_allocate_fake_ip_v4("dual.example")
            .expect("fake ipv4");
        let fake_v6 = state
            .lookup_or_allocate_fake_ip_v6("dual.example")
            .expect("fake ipv6");

        let restored_v4 = state.restore_fake_ip_destination(&Destination {
            host: fake_v4.to_string(),
            port: 80,
        });
        let restored_v6 = state.restore_fake_ip_destination(&Destination {
            host: fake_v6.to_string(),
            port: 443,
        });

        assert_eq!(restored_v4.host, "dual.example");
        assert_eq!(restored_v6.host, "dual.example");
        assert_ne!(fake_v4.to_string(), fake_v6.to_string());
    }

    #[test]
    fn fake_ip_ipv6_capacity_evicts_oldest_mapping() {
        let metrics = Arc::new(MetricsBundle::new("rust-core", "fake-ip-v6-evict").expect("metrics"));
        let state = EngineState::new(
            CoreConfig {
                dns: DnsConfig {
                    fake_ip: DnsFakeIpConfig {
                        enabled: true,
                        range: Some("198.18.0.0/15".to_string()),
                        range_v6: Some("fd00:198:18::/126".to_string()),
                    },
                    ..CoreConfig::default().dns
                },
                ..CoreConfig::default()
            },
            metrics,
        );

        let first = state
            .lookup_or_allocate_fake_ip_v6_with_ttl("first-v6.example", Some(30))
            .expect("first fake ipv6");
        let second = state
            .lookup_or_allocate_fake_ip_v6_with_ttl("second-v6.example", Some(30))
            .expect("second fake ipv6");
        let third = state
            .lookup_or_allocate_fake_ip_v6_with_ttl("third-v6.example", Some(30))
            .expect("third fake ipv6");

        assert_ne!(first, second);
        assert!(third == first || third == second);

        let restored = state.restore_fake_ip_destination(&Destination {
            host: third.to_string(),
            port: 443,
        });
        assert_eq!(restored.host, "third-v6.example");
    }

    async fn handle_ss_server_connection(
        method: CipherKind,
        mut stream: ProxyServerStream<TcpStream>,
    ) {
        let target = stream.handshake().await.expect("ss handshake");
        let mut remote = match target {
            ShadowsocksAddress::SocketAddress(addr) => {
                TcpStream::connect(addr).await.expect("connect remote")
            }
            ShadowsocksAddress::DomainNameAddress(domain, port) => {
                TcpStream::connect((domain.as_str(), port))
                    .await
                    .expect("connect remote")
            }
        };
        let (mut sr, mut sw) = tokio::io::split(stream);
        let (mut rr, mut rw) = remote.split();
        let l2r = copy_from_encrypted(method, &mut sr, &mut rw);
        let r2l = copy_to_encrypted(method, &mut rr, &mut sw);
        let _ = tokio::try_join!(l2r, r2l);
    }
}
