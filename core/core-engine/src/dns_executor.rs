use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use core_pipeline::PipelineStage;
use core_session::{SessionMeta, TerminationReason};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record};
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::{
    BoxedProxyStream, CoreConfig, Destination, DnsConfig, DnsRuleConfig, DnsServerConfig,
    EngineState, IngressKind, ProxyStream, build_tls_connector_for_skip_verify,
    cache_dns_response, connect_udp_via_upstream_with_runtime, connect_via_upstream_with_runtime,
    dns_ttl_seconds, dns_upstream_candidates, fetch_cached_dns_response, parse_destination,
    rewrite_dns_id,
};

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

pub async fn handle_dns_request(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    packet: Vec<u8>,
    engine: Arc<EngineState>,
) -> Result<()> {
    let response = process_dns_packet(&engine, IngressKind::Dns, peer.to_string(), packet).await?;
    socket.send_to(&response, peer).await?;
    Ok(())
}

pub async fn process_dns_packet(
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
    let effective_target = format_target_for_session(&query.name().to_utf8(), 53);
    let route = engine.resolve_route(
        &Destination {
            host: query.name().to_utf8(),
            port: 53,
        },
        "dns",
    );
    let session = engine.begin_session(
        ingress.clone(),
        SessionMeta {
            client_peer: target.clone(),
            requested_target: effective_target.clone(),
            effective_target,
            ingress_kind: match ingress {
                IngressKind::Dns => "dns",
                IngressKind::Tun => "tun",
                IngressKind::SocksTcp => "socks_tcp",
                IngressKind::SocksUdp => "socks_udp",
            }
            .to_string(),
            protocol: "dns".to_string(),
            route_labels: route.route_labels.clone(),
        },
    );
    let cache_key = format!("{}:{:?}", query.name(), query.query_type());

    engine.metrics.record_pipeline(
        PipelineStage::IngressRx,
        "dns",
        &session.route_labels,
        packet.len() as u64,
        0.1,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::Classify,
        "dns",
        &session.route_labels,
        packet.len() as u64,
        0.1,
        None,
    );
    engine.metrics.record_pipeline(
        PipelineStage::DnsResolve,
        "dns",
        &session.route_labels,
        packet.len() as u64,
        0.1,
        None,
    );

    if engine.config.dns.cache {
        if let Some(cached) = fetch_cached_dns_response(&engine.runtime.dns_cache, &cache_key) {
            let response = rewrite_dns_id(&cached.response, message.id())?;
            engine
                .metrics
                .record_flow_bytes("dns", "egress", &session.route_labels, cached.response.len() as u64);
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
        cache_dns_response(&engine.runtime.dns_cache, cache_key, response.clone(), ttl);
    }

    engine
        .metrics
        .record_flow_bytes("dns", "ingress", &session.route_labels, packet.len() as u64);
    engine
        .metrics
        .record_flow_bytes("dns", "egress", &session.route_labels, response.len() as u64);
    engine.metrics.record_pipeline(
        PipelineStage::EgressTx,
        "dns",
        &session.route_labels,
        response.len() as u64,
        0.1,
        None,
    );
    engine.close_session(session.session_id, TerminationReason::Normal);
    Ok(response)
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
        Some(query) if matches!(query.query_type(), RecordType::A | RecordType::AAAA) => query.clone(),
        _ => return Ok(response_packet.to_vec()),
    };
    let domain = query.name().to_utf8();
    let fake_answer = match query.query_type() {
        RecordType::A => engine.lookup_or_allocate_fake_ip_v4(&domain).map(|ip| RData::A(A(ip))),
        RecordType::AAAA => engine.lookup_or_allocate_fake_ip_v6(&domain).map(|ip| RData::AAAA(AAAA(ip))),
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
    let upstream = server.address.as_ref().context("udp dns server missing address")?;
    let upstream_destination = parse_destination(upstream)?;
    let mut response = vec![0u8; 4096];
    if server.detour == "proxy" {
        let mut transport = connect_udp_via_upstream_with_runtime(
            engine.runtime.as_ref(),
            &engine.config.upstream,
            Some(&upstream_destination),
        )
        .await?;
        let resource_event = timeout(
            Duration::from_secs(10),
            transport.send_to_tracked(&upstream_destination, packet),
        )
        .await??;
        if let Some(resource_event) = resource_event {
            engine.metrics.record_runtime_resource(
                "dns",
                resource_event.resource,
                resource_event.event,
            );
        }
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
    let upstream = server.address.as_ref().context("tcp dns server missing address")?;
    let upstream_destination = parse_destination(upstream)?;
    let mut stream: Box<dyn ProxyStream> = if server.detour == "proxy" {
        connect_via_upstream_with_runtime(
            engine.runtime.as_ref(),
            &engine.config.upstream,
            &upstream_destination,
        )
        .await?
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
    let stream: Box<dyn ProxyStream> = if server.detour == "proxy" {
        connect_via_upstream_with_runtime(
            engine.runtime.as_ref(),
            &engine.config.upstream,
            &upstream_destination,
        )
        .await?
    } else {
        Box::new(
            TcpStream::connect(format!(
                "{}:{}",
                upstream_destination.host, upstream_destination.port
            ))
            .await?,
        )
    };
    let connector = build_tls_connector_for_skip_verify(server.skip_cert_verify)?;
    let server_name = rustls::pki_types::ServerName::try_from(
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
    timeout(Duration::from_secs(10), tls_stream.read_exact(&mut response)).await??;
    Ok(response)
}

async fn exchange_dns_via_doh(
    engine: &EngineState,
    packet: &[u8],
    server: &SelectedDnsServer,
) -> Result<Vec<u8>> {
    let upstream = server.address.as_ref().context("doh dns server missing address")?;
    let url = Url::parse(upstream).context("invalid doh url")?;
    if server.detour == "direct" {
        let response = engine
            .runtime
            .doh_client
            .post(url)
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message")
            .body(packet.to_vec())
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("doh server returned {}", response.status());
        }
        return Ok(response.bytes().await?.to_vec());
    }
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
    let stream: Box<dyn ProxyStream> = connect_via_upstream_with_runtime(
        engine.runtime.as_ref(),
        &engine.config.upstream,
        &destination,
    )
    .await?;
    let mut stream: BoxedProxyStream = if url.scheme() == "https" {
        let connector = build_tls_connector_for_skip_verify(server.skip_cert_verify)?;
        let server_name =
            rustls::pki_types::ServerName::try_from(server.sni.clone().unwrap_or_else(|| host.to_string()))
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
    timeout(Duration::from_secs(10), stream.write_all(request.as_bytes())).await??;
    timeout(Duration::from_secs(10), stream.write_all(packet)).await??;
    timeout(Duration::from_secs(10), stream.flush()).await??;

    let response = read_http_response(&mut stream, Duration::from_secs(20)).await?;
    if response.status_code / 100 != 2 {
        bail!("doh server returned {}", response.status_code);
    }
    Ok(response.body)
}

async fn exchange_dns_via_system(
    engine: &EngineState,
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
    let resolver = engine.runtime.system_resolver(server.ipv6);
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

fn select_legacy_dns_servers(config: &DnsConfig) -> Result<Vec<SelectedDnsServer>> {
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
    config: &DnsConfig,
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

fn format_target_for_session(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct SimpleHttpResponse {
    status_code: u16,
    body: Vec<u8>,
}

async fn read_http_response(
    stream: &mut BoxedProxyStream,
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
            let value_trimmed = value.trim().to_string();
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value_trimmed.parse::<usize>().ok();
            }
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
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
