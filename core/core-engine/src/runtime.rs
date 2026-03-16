use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use core_pipeline::PipelineStage;
use core_session::{SessionMeta, TerminationReason};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use crate::{
    Destination, EngineState, IngressKind, ResolvedRoute, UdpUpstreamTransport,
    build_socks5_udp_packet, mark_connected, parse_socks5_udp_packet, process_dns_packet,
    protocol_executor::{connect_tcp_outbound, connect_udp_outbound, recycle_udp_outbound, UdpTransportKey},
    read_destination, record_tcp_connect_start, relay_tcp_streams, send_socks_reply,
};

#[derive(Debug, serde::Deserialize)]
struct PacketConnectRequest {
    protocol: String,
    host: String,
    port: u16,
    family: Option<String>,
}

pub async fn handle_socks_connection(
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
    let protocol = if header[1] == 3 { "udp" } else { "tcp" };
    let route = engine.resolve_route(&destination, protocol);
    let target = format_target_for_session(&destination.host, destination.port);
    let session = engine.begin_session(
        if header[1] == 3 {
            IngressKind::SocksUdp
        } else {
            IngressKind::SocksTcp
        },
        SessionMeta {
            client_peer: peer.to_string(),
            requested_target: target.clone(),
            effective_target: target,
            ingress_kind: if header[1] == 3 {
                "socks_udp".to_string()
            } else {
                "socks_tcp".to_string()
            },
            protocol: protocol.to_string(),
            route_labels: route.route_labels.clone(),
        },
    );
    record_tcp_connect_start(&engine, &session.protocol, &session.route_labels);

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

pub async fn handle_packet_connection(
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
        let response = process_dns_packet(&engine, IngressKind::Tun, "packet-dns".to_string(), packet).await?;
        stream
            .write_u16(response.len().try_into().context("dns response too large")?)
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
    let target = format_target_for_session(&destination.host, destination.port);
    let session = engine.begin_session(
        IngressKind::Tun,
        SessionMeta {
            client_peer: "packet".to_string(),
            requested_target: target.clone(),
            effective_target: target,
            ingress_kind: "tun".to_string(),
            protocol: "tcp".to_string(),
            route_labels: route.route_labels.clone(),
        },
    );
    record_tcp_connect_start(&engine, &session.protocol, &session.route_labels);

    if route.route_labels.route_decision == "reject" {
        stream.write_all(b"ERR rejected\n").await?;
        engine.metrics.record_pipeline(
            PipelineStage::RouteMatch,
            "tcp",
            &session.route_labels,
            0,
            0.1,
            Some("rejected"),
        );
        engine.close_session(session.session_id, TerminationReason::InternalError);
        bail!("route rejected packet destination {}", destination.host);
    }

    let connect_started = std::time::Instant::now();
    let mut outbound = match connect_tcp_outbound(&route, &destination, engine.runtime.as_ref()).await {
        Ok(stream) => stream,
        Err(err) => {
            stream.write_all(b"ERR upstream_connect_failed\n").await?;
            engine.metrics.record_pipeline(
                PipelineStage::UpstreamSelect,
                "tcp",
                &session.route_labels,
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
        &session.route_labels,
        0,
        connect_started.elapsed().as_secs_f64() * 1000.0,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::Forward,
        "tcp",
        &session.route_labels,
        0,
        0.1,
        None,
    );
    relay_tcp_streams(
        &engine,
        session.session_id,
        &session.route_labels,
        &mut stream,
        &mut outbound,
        "tcp",
    )
    .await
}

async fn handle_tcp_connect(
    mut stream: TcpStream,
    destination: Destination,
    route: ResolvedRoute,
    session: crate::SessionContext,
    engine: Arc<EngineState>,
) -> Result<()> {
    if route.route_labels.route_decision == "reject" {
        send_socks_reply(&mut stream, 0x02, &SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        engine.metrics.record_pipeline(
            PipelineStage::RouteMatch,
            "tcp",
            &session.route_labels,
            0,
            0.1,
            Some("rejected"),
        );
        engine.close_session(session.session_id, TerminationReason::InternalError);
        bail!("route rejected destination {}", destination.host);
    }
    let connect_started = std::time::Instant::now();
    let mut outbound = match connect_tcp_outbound(&route, &destination, engine.runtime.as_ref()).await {
        Ok(stream) => stream,
        Err(err) => {
            send_socks_reply(&mut stream, 0x05, &SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            engine.metrics.record_pipeline(
                PipelineStage::UpstreamSelect,
                "tcp",
                &session.route_labels,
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
        &session.route_labels,
        0,
        connect_started.elapsed().as_secs_f64() * 1000.0,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::Forward,
        "tcp",
        &session.route_labels,
        0,
        0.1,
        None,
    );
    relay_tcp_streams(
        &engine,
        session.session_id,
        &session.route_labels,
        &mut stream,
        &mut outbound,
        "tcp",
    )
    .await
}

async fn handle_udp_associate(
    mut stream: TcpStream,
    session: crate::SessionContext,
    engine: Arc<EngineState>,
) -> Result<()> {
    let bind_ip = stream.local_addr()?.ip();
    let udp_socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let bind_addr = udp_socket.local_addr()?;
    send_socks_reply(&mut stream, 0x00, &bind_addr).await?;

    relay_udp_with_route_transport(stream, udp_socket, session, engine).await
}

async fn relay_udp_with_route_transport(
    mut stream: TcpStream,
    udp_socket: UdpSocket,
    session: crate::SessionContext,
    engine: Arc<EngineState>,
) -> Result<()> {
    let mut control = [0u8; 1];
    let mut client_addr: Option<SocketAddr> = None;
    let mut client_buffer = vec![0u8; 65535];
    let mut upstream_buffer = vec![0u8; 65535];
    let mut transport: Option<UdpUpstreamTransport> = None;
    let mut transport_key: Option<UdpTransportKey> = None;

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
                let route = engine.resolve_route(&destination, "udp");
                if route.route_labels.route_decision == "reject" {
                    engine.metrics.record_pipeline(
                        PipelineStage::RouteMatch,
                        "udp",
                        &route.route_labels,
                        0,
                        0.1,
                        Some("rejected"),
                    );
                    continue;
                }
                let (next_key, next_transport) = match connect_udp_outbound(
                    &route,
                    &destination,
                    engine.runtime.as_ref(),
                    &engine.metrics,
                    "udp",
                ).await {
                    Ok((key, new_transport)) if transport_key.as_ref() == Some(&key) => (key, None),
                    Ok((key, new_transport)) => (key, Some(new_transport)),
                    Err(err) => {
                        engine.close_session(session.session_id, TerminationReason::InternalError);
                        return Err(err);
                    }
                };
                if let Some(new_transport) = next_transport {
                    if let (Some(previous_key), Some(previous_transport)) = (transport_key.take(), transport.take()) {
                        recycle_udp_outbound(
                            engine.runtime.as_ref(),
                            previous_key,
                            previous_transport,
                            &engine.metrics,
                            "udp",
                        );
                    }
                    transport = Some(new_transport);
                    transport_key = Some(next_key);
                }
                if let Some(transport) = transport.as_mut() {
                    if let Some(resource_event) = transport.send_to_tracked(&destination, payload).await? {
                        engine.metrics.record_runtime_resource(
                            "udp",
                            resource_event.resource,
                            resource_event.event,
                        );
                    }
                } else {
                    bail!("udp transport missing after route resolution");
                }
                engine.metrics.record_pipeline(PipelineStage::Forward, "udp", &route.route_labels, payload.len() as u64, 0.1, None);
                engine.metrics.record_flow_bytes("udp", "ingress", &route.route_labels, payload.len() as u64);
            }
            recv = async { transport.as_mut().unwrap().recv_from(&mut upstream_buffer).await }, if transport.is_some() => {
                let (size, destination) = recv?;
                if let Some(client_addr) = client_addr {
                    let route = engine.resolve_route(&destination, "udp");
                    let packet = build_socks5_udp_packet(&destination, &upstream_buffer[..size])?;
                    udp_socket.send_to(&packet, client_addr).await?;
                    engine.metrics.record_pipeline(PipelineStage::EgressTx, "udp", &route.route_labels, size as u64, 0.1, None);
                    engine.metrics.record_flow_bytes("udp", "egress", &route.route_labels, size as u64);
                }
            }
        }
    }

    if let (Some(key), Some(transport)) = (transport_key.take(), transport.take()) {
        recycle_udp_outbound(
            engine.runtime.as_ref(),
            key,
            transport,
            &engine.metrics,
            "udp",
        );
    }
    engine.close_session(session.session_id, TerminationReason::Normal);
    Ok(())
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
                Ok(IpAddr::V4(_)) => bail!("ipv6 packet family does not accept ipv4 literal destination"),
                Err(_) => bail!("ipv6 packet family currently requires an ipv6 literal destination"),
            }
        }
        other => bail!("unsupported packet address family {}", other),
    }
}

fn format_target_for_session(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
