mod direct;
mod shadowsocks;
mod trojan;

use anyhow::{Result, bail};
use core_observability::MetricsBundle;

use crate::{
    BoxedProxyStream, Destination, ProxyNodeConfig, ResolvedRoute, RuntimeSubstrate,
    UdpUpstreamTransport, UpstreamConfig,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpTransportKey(String);

impl UdpTransportKey {
    fn new(value: String) -> Self {
        Self(value)
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

pub async fn connect_tcp_outbound(
    route: &ResolvedRoute,
    destination: &Destination,
    runtime: &RuntimeSubstrate,
) -> Result<BoxedProxyStream> {
    connect_tcp_via_upstream(runtime, &route.upstream, destination).await
}

pub async fn connect_udp_outbound(
    route: &ResolvedRoute,
    destination: &Destination,
    runtime: &RuntimeSubstrate,
    metrics: &MetricsBundle,
    protocol: &str,
) -> Result<(UdpTransportKey, UdpUpstreamTransport)> {
    let key = udp_transport_key(&route.upstream, destination)?;
    let transport = match runtime.take_udp_transport(key.as_str()) {
        Some(transport) => {
            metrics.record_runtime_resource(protocol, "udp_transport_pool", "hit");
            transport
        }
        None => {
            metrics.record_runtime_resource(protocol, "udp_transport_pool", "miss");
            connect_udp_via_upstream(runtime, &route.upstream, Some(destination)).await?
        }
    };
    Ok((key, transport))
}

pub async fn connect_tcp_via_upstream(
    runtime: &RuntimeSubstrate,
    upstream: &UpstreamConfig,
    destination: &Destination,
) -> Result<BoxedProxyStream> {
    match upstream.mode.as_str() {
        "direct" => direct::connect_tcp(destination).await,
        "socks5" => direct::connect_via_socks5(upstream, destination).await,
        "http_connect" => direct::connect_via_http_connect(upstream, destination).await,
        "trojan" => trojan::connect_tcp(
            runtime,
            upstream
                .node
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("trojan upstream requires node config"))?,
            destination,
        )
        .await,
        "ss" => shadowsocks::connect_tcp(
            runtime,
            upstream
                .node
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("ss upstream requires node config"))?,
            destination,
        )
        .await,
        other => bail!("unsupported upstream mode {}", other),
    }
}

pub async fn connect_udp_via_upstream(
    runtime: &RuntimeSubstrate,
    upstream: &UpstreamConfig,
    destination: Option<&Destination>,
) -> Result<UdpUpstreamTransport> {
    match upstream.mode.as_str() {
        "direct" => direct::connect_udp().await,
        "ss" => shadowsocks::connect_udp(
            runtime,
            upstream
                .node
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("ss udp upstream requires node config"))?,
        )
        .await,
        "trojan" => trojan::connect_udp(
            runtime,
            upstream
                .node
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("trojan udp upstream requires node config"))?,
            destination.ok_or_else(|| anyhow::anyhow!("trojan udp upstream requires destination"))?,
        )
        .await,
        other => bail!("unsupported udp upstream mode {}", other),
    }
}

fn udp_transport_key(upstream: &UpstreamConfig, destination: &Destination) -> Result<UdpTransportKey> {
    match upstream.mode.as_str() {
        "direct" => Ok(UdpTransportKey::new("direct".to_string())),
        "ss" => Ok(UdpTransportKey::new(format!(
            "ss:{}",
            node_key(upstream.node.as_ref(), "ss udp upstream requires node config")?
        ))),
        "trojan" => Ok(UdpTransportKey::new(format!(
            "trojan:{}:{}",
            node_key(upstream.node.as_ref(), "trojan udp upstream requires node config")?,
            format_target(destination)
        ))),
        "reject" => bail!("udp relay rejected by route"),
        other => bail!("unsupported udp upstream mode {other}"),
    }
}

fn node_key(node: Option<&ProxyNodeConfig>, missing: &str) -> Result<String> {
    let node = node.ok_or_else(|| anyhow::anyhow!("{}", missing))?;
    Ok(format!(
        "{}:{}:{}:{}:{}",
        node.protocol,
        node.server,
        node.port,
        node.cipher.as_deref().unwrap_or(""),
        node.sni.as_deref().unwrap_or("")
    ))
}

fn format_target(destination: &Destination) -> String {
    if destination.host.contains(':') && !destination.host.starts_with('[') {
        format!("[{}]:{}", destination.host, destination.port)
    } else {
        format!("{}:{}", destination.host, destination.port)
    }
}

pub fn recycle_udp_outbound(
    runtime: &RuntimeSubstrate,
    key: UdpTransportKey,
    transport: UdpUpstreamTransport,
    metrics: &MetricsBundle,
    protocol: &str,
) {
    metrics.record_runtime_resource(protocol, "udp_transport_pool", "recycle");
    runtime.recycle_udp_transport(key.0, transport);
}
