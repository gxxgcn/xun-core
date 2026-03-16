use anyhow::Result;
use shadowsocks::net::UdpSocket as ShadowsocksUdpSocket;
use shadowsocks::relay::udprelay::ProxySocket as ShadowsocksProxySocket;
use shadowsocks::ProxyClientStream;

use crate::{
    BoxedProxyStream, Destination, ProxyNodeConfig, RuntimeSubstrate, UdpUpstreamTransport,
    destination_to_shadowsocks_address,
};

pub async fn connect_tcp(
    runtime: &RuntimeSubstrate,
    node: &ProxyNodeConfig,
    destination: &Destination,
) -> Result<BoxedProxyStream> {
    let server = runtime.shadowsocks_server_config(node)?;
    let address = destination_to_shadowsocks_address(destination);
    let context = runtime.shadowsocks_context();
    let stream = ProxyClientStream::connect(context, server.as_ref(), address).await?;
    Ok(Box::new(stream))
}

pub async fn connect_udp(runtime: &RuntimeSubstrate, node: &ProxyNodeConfig) -> Result<UdpUpstreamTransport> {
    let server = runtime.shadowsocks_server_config(node)?;
    let socket = ShadowsocksProxySocket::<ShadowsocksUdpSocket>::connect(
        runtime.shadowsocks_context(),
        server.as_ref(),
    )
    .await?;
    Ok(UdpUpstreamTransport::Shadowsocks(socket))
}
