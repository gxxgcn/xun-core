use anyhow::{Result, anyhow, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::{
    BoxedProxyStream, Destination, UpstreamConfig, consume_socks_bound_addr, format_socket_target,
};

pub async fn connect_tcp(destination: &Destination) -> Result<BoxedProxyStream> {
    TcpStream::connect(format_socket_target(&destination.host, destination.port))
        .await
        .map(|stream| Box::new(stream) as BoxedProxyStream)
        .map_err(Into::into)
}

pub async fn connect_udp() -> Result<crate::UdpUpstreamTransport> {
    Ok(crate::UdpUpstreamTransport::Direct(crate::DirectUdpTransport {
        socket: UdpSocket::bind("0.0.0.0:0").await?,
        resolved_targets: std::collections::HashMap::new(),
    }))
}

pub async fn connect_via_socks5(
    upstream: &UpstreamConfig,
    destination: &Destination,
) -> Result<BoxedProxyStream> {
    let upstream_addr = upstream
        .address
        .as_ref()
        .ok_or_else(|| anyhow!("socks5 upstream requires address"))?;
    let mut stream = TcpStream::connect(upstream_addr).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut auth = [0u8; 2];
    stream.read_exact(&mut auth).await?;
    if auth != [5, 0] {
        bail!("upstream socks5 auth negotiation failed");
    }
    let host = destination.host.as_bytes();
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&destination.port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[1] != 0 {
        bail!("upstream socks5 connect failed with code {}", header[1]);
    }
    consume_socks_bound_addr(&mut stream, header[3]).await?;
    Ok(Box::new(stream))
}

pub async fn connect_via_http_connect(
    upstream: &UpstreamConfig,
    destination: &Destination,
) -> Result<BoxedProxyStream> {
    let upstream_addr = upstream
        .address
        .as_ref()
        .ok_or_else(|| anyhow!("http_connect upstream requires address"))?;
    let mut stream = TcpStream::connect(upstream_addr).await?;
    let request = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
        destination.host, destination.port, destination.host, destination.port
    );
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let read = stream.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buf[..read]);
        if response.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let response = String::from_utf8_lossy(&response);
    if !response.starts_with("HTTP/1.1 200") && !response.starts_with("HTTP/1.0 200") {
        bail!(
            "http connect failed: {}",
            response.lines().next().unwrap_or("unknown")
        );
    }
    Ok(Box::new(stream))
}
