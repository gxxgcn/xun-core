use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::config::{LookupIpStrategy, ResolverConfig, ResolverOpts};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::system_conf::read_system_conf;
use moka::Expiry;
use moka::sync::Cache;
use parking_lot::Mutex;
use sha2::{Digest, Sha224};
use shadowsocks::config::ServerType;
use shadowsocks::context::{Context as ShadowsocksContext, SharedContext};
use shadowsocks::ServerConfig as ShadowsocksServerConfig;
use tokio_rustls::TlsConnector;

use crate::{
    CachedDnsResponse, ProxyNodeConfig, build_shadowsocks_server_config,
    build_tls_connector_for_skip_verify, parse_shadowsocks_cipher, UdpUpstreamTransport,
};

#[derive(Debug, Clone)]
struct DnsCacheExpiry;

impl Expiry<String, CachedDnsResponse> for DnsCacheExpiry {
    fn expire_after_create(
        &self,
        _key: &String,
        value: &CachedDnsResponse,
        _created_at: std::time::Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

pub struct RuntimeSubstrate {
    pub doh_client: reqwest::Client,
    pub dns_cache: Cache<String, CachedDnsResponse>,
    shadowsocks_context: SharedContext,
    shadowsocks_servers: Mutex<HashMap<String, Arc<ShadowsocksServerConfig>>>,
    udp_transport_pool: Mutex<HashMap<String, Vec<UdpUpstreamTransport>>>,
    trojan_tls_connector: TlsConnector,
    trojan_tls_connector_insecure: TlsConnector,
    trojan_password_hashes: Mutex<HashMap<String, String>>,
    system_resolver_v4: Resolver<TokioConnectionProvider>,
    system_resolver_dual: Resolver<TokioConnectionProvider>,
}

impl RuntimeSubstrate {
    pub fn new() -> Self {
        Self {
            doh_client: reqwest::Client::builder()
                .pool_idle_timeout(Duration::from_secs(30))
                .tcp_keepalive(Duration::from_secs(30))
                .build()
                .expect("doh client should build"),
            dns_cache: Self::build_dns_cache(),
            shadowsocks_context: ShadowsocksContext::new_shared(ServerType::Local),
            shadowsocks_servers: Mutex::new(HashMap::new()),
            udp_transport_pool: Mutex::new(HashMap::new()),
            trojan_tls_connector: build_tls_connector_for_skip_verify(false)
                .expect("trojan tls connector should build"),
            trojan_tls_connector_insecure: build_tls_connector_for_skip_verify(true)
                .expect("trojan insecure tls connector should build"),
            trojan_password_hashes: Mutex::new(HashMap::new()),
            system_resolver_v4: build_system_resolver(LookupIpStrategy::Ipv4Only),
            system_resolver_dual: build_system_resolver(LookupIpStrategy::Ipv4AndIpv6),
        }
    }

    pub fn shadowsocks_context(&self) -> SharedContext {
        self.shadowsocks_context.clone()
    }

    pub fn shadowsocks_server_config(
        &self,
        node: &ProxyNodeConfig,
    ) -> anyhow::Result<Arc<ShadowsocksServerConfig>> {
        let key = protocol_node_key(node);
        if let Some(server) = self.shadowsocks_servers.lock().get(&key).cloned() {
            return Ok(server);
        }
        let method = parse_shadowsocks_cipher(node)?;
        let server = Arc::new(build_shadowsocks_server_config(node, method)?);
        self.shadowsocks_servers.lock().insert(key, server.clone());
        Ok(server)
    }

    pub fn trojan_connector(&self, skip_cert_verify: bool) -> TlsConnector {
        if skip_cert_verify {
            self.trojan_tls_connector_insecure.clone()
        } else {
            self.trojan_tls_connector.clone()
        }
    }

    pub fn trojan_password_hash(&self, node: &ProxyNodeConfig) -> String {
        let key = protocol_node_key(node);
        if let Some(password_hash) = self.trojan_password_hashes.lock().get(&key).cloned() {
            return password_hash;
        }
        let password_hash = hex::encode(Sha224::digest(node.password.as_bytes()));
        self.trojan_password_hashes
            .lock()
            .insert(key, password_hash.clone());
        password_hash
    }

    pub fn take_udp_transport(&self, key: &str) -> Option<UdpUpstreamTransport> {
        let mut pool = self.udp_transport_pool.lock();
        let transports = pool.get_mut(key)?;
        let transport = transports.pop();
        if transports.is_empty() {
            pool.remove(key);
        }
        transport
    }

    pub fn recycle_udp_transport(&self, key: String, transport: UdpUpstreamTransport) {
        if matches!(transport, UdpUpstreamTransport::Direct(_)) {
            return;
        }
        let mut pool = self.udp_transport_pool.lock();
        let entry = pool.entry(key).or_default();
        if entry.len() < 2 {
            entry.push(transport);
        }
    }

    pub fn system_resolver(&self, ipv6: bool) -> &Resolver<TokioConnectionProvider> {
        if ipv6 {
            &self.system_resolver_dual
        } else {
            &self.system_resolver_v4
        }
    }

    pub fn build_dns_cache() -> Cache<String, CachedDnsResponse> {
        Cache::builder()
            .max_capacity(2048)
            .expire_after(DnsCacheExpiry)
            .build()
    }
}

fn build_system_resolver(ip_strategy: LookupIpStrategy) -> Resolver<TokioConnectionProvider> {
    let mut config = ResolverConfig::new();
    if let Ok((system_config, _)) = read_system_conf() {
        config = system_config;
    }
    let mut opts = ResolverOpts::default();
    opts.ip_strategy = ip_strategy;
    Resolver::builder_with_config(config, TokioConnectionProvider::default())
        .with_options(opts)
        .build()
}

fn protocol_node_key(node: &ProxyNodeConfig) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        node.protocol,
        node.server,
        node.port,
        node.password,
        node.cipher.as_deref().unwrap_or(""),
        node.sni.as_deref().unwrap_or(""),
        node.skip_cert_verify
    )
}
