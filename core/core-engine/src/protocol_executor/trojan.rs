use anyhow::{Result, anyhow};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;

use crate::{
    BoxedProxyStream, Destination, ProxyNodeConfig, RuntimeSubstrate, TrojanUdpTransport,
    UdpUpstreamTransport, build_trojan_request, format_socket_target,
};

pub async fn connect_tcp(
    runtime: &RuntimeSubstrate,
    node: &ProxyNodeConfig,
    destination: &Destination,
) -> Result<BoxedProxyStream> {
    let tcp = TcpStream::connect(format_socket_target(&node.server, node.port)).await?;
    let connector = runtime.trojan_connector(node.skip_cert_verify);
    let server_name = ServerName::try_from(
        node.sni
            .as_deref()
            .unwrap_or(node.server.as_str())
            .to_string(),
    )
    .map_err(|_| anyhow!("invalid trojan server name"))?;
    let mut stream = connector.connect(server_name, tcp).await?;
    let password_hash = runtime.trojan_password_hash(node);
    let request = build_trojan_request(&password_hash, 0x01, destination);
    tokio::io::AsyncWriteExt::write_all(&mut stream, &request).await?;
    Ok(Box::new(stream))
}

pub async fn connect_udp(
    runtime: &RuntimeSubstrate,
    node: &ProxyNodeConfig,
    _destination: &Destination,
) -> Result<UdpUpstreamTransport> {
    let tcp = TcpStream::connect(format_socket_target(&node.server, node.port)).await?;
    let connector = runtime.trojan_connector(node.skip_cert_verify);
    let server_name = ServerName::try_from(
        node.sni
            .as_deref()
            .unwrap_or(node.server.as_str())
            .to_string(),
    )
    .map_err(|_| anyhow!("invalid trojan server name"))?;
    let stream = connector.connect(server_name, tcp).await?;
    let password_hash = runtime.trojan_password_hash(node);
    Ok(UdpUpstreamTransport::Trojan(TrojanUdpTransport {
        stream: Box::new(stream),
        password_hash,
        header_written: false,
    }))
}
