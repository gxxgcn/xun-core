#!/usr/bin/env python3
import argparse
import ipaddress
import ssl
import socket
import struct
import sys
import time
from urllib.parse import urlparse


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("unexpected eof")
        data += chunk
    return data


def socks5_connect(proxy_host, proxy_port, target_host, target_port, connect_timeout=15):
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=connect_timeout)
    except socket.timeout as exc:
        raise RuntimeError("upstream connect timeout") from exc
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise RuntimeError("socks5 auth negotiation failed")
    host_bytes = target_host.encode()
    req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)
    sock.sendall(req)
    header = recv_exact(sock, 4)
    if header[1] != 0x00:
        raise RuntimeError(f"socks5 connect failed: {header[1]}")
    atyp = header[3]
    if atyp == 1:
        recv_exact(sock, 6)
    elif atyp == 3:
        size = recv_exact(sock, 1)[0]
        recv_exact(sock, size + 2)
    elif atyp == 4:
        recv_exact(sock, 18)
    return sock


def infer_family(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "ipv4"
    return "ipv6" if ip.version == 6 else "ipv4"


def packet_connect(packet_host, packet_port, target_host, target_port, connect_timeout=15, idle_timeout=10):
    sock = socket.create_connection((packet_host, packet_port), timeout=connect_timeout)
    request = (
        f'{{"protocol":"tcp","host":"{target_host}","port":{target_port},"family":"{infer_family(target_host)}"}}\n'
    ).encode()
    sock.sendall(request)
    sock.settimeout(idle_timeout)
    response = b""
    while not response.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise RuntimeError("packet ingress closed before acknowledgement")
        response += chunk
        if len(response) > 4096:
            raise RuntimeError("packet ingress acknowledgement too large")
    if response != b"OK\n":
        raise RuntimeError(f"packet ingress rejected request: {response.decode(errors='ignore').strip()}")
    return sock


def open_http_connection(proxy_host, proxy_port, parsed, connect_timeout=15, tls_timeout=15, idle_timeout=10, connect_host=None, skip_cert_verify=False, server_name=None):
    host = parsed.hostname or "example.com"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    sock = socks5_connect(proxy_host, proxy_port, connect_host or host, port, connect_timeout=connect_timeout)
    if parsed.scheme == "https":
        context = ssl._create_unverified_context() if skip_cert_verify else ssl.create_default_context()
        sock.settimeout(tls_timeout)
        try:
            sock = context.wrap_socket(sock, server_hostname=server_name or host)
        except socket.timeout as exc:
            raise RuntimeError("tls handshake timeout") from exc
    sock.settimeout(idle_timeout)
    return sock, host, port


def open_packet_http_connection(packet_host, packet_port, parsed, connect_timeout=15, tls_timeout=15, idle_timeout=10, connect_host=None, server_name=None):
    host = parsed.hostname or "example.com"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    sock = packet_connect(packet_host, packet_port, connect_host or host, port, connect_timeout=connect_timeout, idle_timeout=idle_timeout)
    if parsed.scheme == "https":
        context = ssl.create_default_context()
        sock.settimeout(tls_timeout)
        try:
            sock = context.wrap_socket(sock, server_hostname=server_name or host)
        except socket.timeout as exc:
            raise RuntimeError("tls handshake timeout") from exc
    sock.settimeout(idle_timeout)
    return sock, host, port


def recv_http_response(sock, min_body_bytes=1, chunk_size=65536, first_byte_timeout=10, idle_timeout=10):
    data = b""
    received_body = False
    while True:
        try:
            sock.settimeout(first_byte_timeout if not received_body else idle_timeout)
            chunk = sock.recv(chunk_size)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        if b"\r\n\r\n" in data:
            body = data.split(b"\r\n\r\n", 1)[1]
            if len(body) >= min_body_bytes:
                received_body = True
                break
    return data


def recv_http_download(sock, expected_bytes, chunk_size=65536, first_byte_timeout=15, idle_timeout=30):
    header = b""
    body_bytes = 0
    header_complete = False
    while True:
        try:
            sock.settimeout(first_byte_timeout if body_bytes == 0 else idle_timeout)
            chunk = sock.recv(chunk_size)
        except socket.timeout:
            if body_bytes == 0:
                raise RuntimeError("download first byte timeout")
            if body_bytes < expected_bytes:
                raise RuntimeError(f"download stalled after first byte: {body_bytes} < {expected_bytes}")
            break
        if not chunk:
            if body_bytes < expected_bytes:
                raise RuntimeError(f"download interrupted: {body_bytes} < {expected_bytes}")
            break
        if not header_complete:
            header += chunk
            if b"\r\n\r\n" not in header:
                continue
            raw_headers, remainder = header.split(b"\r\n\r\n", 1)
            header_complete = True
            body_bytes += len(remainder)
            header = raw_headers
        else:
            body_bytes += len(chunk)
        if body_bytes >= expected_bytes:
            # Keep draining until EOF so the peer can close cleanly.
            continue
    return body_bytes


def build_dns_query(name, qtype="A"):
    query_id = 0x1234
    query_type = {"A": 1, "AAAA": 28}[qtype.upper()]
    labels = name.strip(".").split(".")
    qname = b"".join(bytes([len(label)]) + label.encode() for label in labels) + b"\x00"
    packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", query_type, 1)
    return query_id, packet


def recv_http_message(sock, chunk_size=65536, timeout_first=10, timeout_idle=10):
    data = b""
    body_started = False
    while True:
        try:
            sock.settimeout(timeout_first if not body_started else timeout_idle)
            chunk = sock.recv(chunk_size)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        if b"\r\n\r\n" in data:
            body_started = True
    return data


def decode_chunked(data):
    out = b""
    cursor = 0
    while True:
        line_end = data.find(b"\r\n", cursor)
        if line_end == -1:
            raise RuntimeError("invalid chunked response")
        size = int(data[cursor:line_end].decode().strip(), 16)
        cursor = line_end + 2
        if size == 0:
            break
        out += data[cursor:cursor + size]
        cursor += size + 2
    return out


def socks5_udp_associate(proxy_host, proxy_port):
    tcp_sock = socket.create_connection((proxy_host, proxy_port), timeout=10)
    tcp_sock.sendall(b"\x05\x01\x00")
    if recv_exact(tcp_sock, 2) != b"\x05\x00":
        raise RuntimeError("socks5 auth negotiation failed")
    tcp_sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    header = recv_exact(tcp_sock, 4)
    if header[1] != 0x00:
        raise RuntimeError(f"socks5 udp associate failed: {header[1]}")
    atyp = header[3]
    if atyp == 1:
        relay_host = socket.inet_ntoa(recv_exact(tcp_sock, 4))
    elif atyp == 3:
        size = recv_exact(tcp_sock, 1)[0]
        relay_host = recv_exact(tcp_sock, size).decode()
    else:
        relay_host = socket.inet_ntop(socket.AF_INET6, recv_exact(tcp_sock, 16))
    relay_port = struct.unpack("!H", recv_exact(tcp_sock, 2))[0]
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.settimeout(10)
    return tcp_sock, udp_sock, relay_host, relay_port


def socks5_strip_udp_header(data):
    if len(data) < 4:
        raise RuntimeError("socks5 udp response too short")
    if data[:2] != b"\x00\x00":
        raise RuntimeError("socks5 udp response has invalid reserved bytes")
    atyp = data[3]
    offset = 4
    if atyp == 1:
        offset += 4
    elif atyp == 3:
        if len(data) < offset + 1:
            raise RuntimeError("socks5 udp response missing domain length")
        size = data[offset]
        offset += 1 + size
    elif atyp == 4:
        offset += 16
    else:
        raise RuntimeError(f"unsupported socks5 udp atyp: {atyp}")
    if len(data) < offset + 2:
        raise RuntimeError("socks5 udp response missing port")
    offset += 2
    return data[offset:]


def run_tcp(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    for _ in range(args.iterations):
        last_error = None
        for _attempt in range(2):
            sock, host, _ = open_http_connection(
                args.proxy_host,
                args.proxy_port,
                parsed,
                connect_timeout=args.connect_timeout,
                tls_timeout=args.tls_timeout,
                idle_timeout=args.idle_timeout,
            )
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: next-core-traffic-gen/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            sock.sendall(req)
            data = recv_http_response(
                sock,
                min_body_bytes=1,
                chunk_size=args.chunk_size,
                first_byte_timeout=args.first_byte_timeout,
                idle_timeout=args.idle_timeout,
            )
            sock.close()
            body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
            if body:
                last_error = None
                break
            last_error = RuntimeError("web page response body is empty")
        if last_error is not None:
            raise last_error
    return 0


def run_download(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    last_len = 0
    for _attempt in range(2):
        sock, host, _ = open_http_connection(
            args.proxy_host,
            args.proxy_port,
            parsed,
            connect_timeout=args.connect_timeout,
            tls_timeout=args.tls_timeout,
            idle_timeout=args.idle_timeout,
        )
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: next-core-traffic-gen/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        sock.sendall(req)
        last_len = recv_http_download(
            sock,
            expected_bytes=args.expected_bytes,
            chunk_size=args.chunk_size,
            first_byte_timeout=args.first_byte_timeout,
            idle_timeout=args.idle_timeout,
        )
        sock.close()
        if last_len >= args.expected_bytes:
            return 0
    raise RuntimeError(f"download too small: {last_len} < {args.expected_bytes}")


def run_packet_tcp(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    for _ in range(args.iterations):
        last_error = None
        for _attempt in range(2):
            sock, host, _ = open_packet_http_connection(
                args.packet_host,
                args.packet_port,
                parsed,
                connect_timeout=args.connect_timeout,
                tls_timeout=args.tls_timeout,
                idle_timeout=args.idle_timeout,
            )
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: next-core-traffic-gen/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            sock.sendall(req)
            data = recv_http_response(
                sock,
                min_body_bytes=1,
                chunk_size=args.chunk_size,
                first_byte_timeout=args.first_byte_timeout,
                idle_timeout=args.idle_timeout,
            )
            sock.close()
            body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
            if body:
                last_error = None
                break
            last_error = RuntimeError("web page response body is empty")
        if last_error is not None:
            raise last_error
    return 0


def run_packet_download(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    last_len = 0
    for _attempt in range(2):
        sock, host, _ = open_packet_http_connection(
            args.packet_host,
            args.packet_port,
            parsed,
            connect_timeout=args.connect_timeout,
            tls_timeout=args.tls_timeout,
            idle_timeout=args.idle_timeout,
        )
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: next-core-traffic-gen/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        sock.sendall(req)
        last_len = recv_http_download(
            sock,
            expected_bytes=args.expected_bytes,
            chunk_size=args.chunk_size,
            first_byte_timeout=args.first_byte_timeout,
            idle_timeout=args.idle_timeout,
        )
        sock.close()
        if last_len >= args.expected_bytes:
            return 0
    raise RuntimeError(f"download too small: {last_len} < {args.expected_bytes}")


def run_packet_dns(args):
    query_id, packet = build_dns_query(args.name, args.qtype)
    family = "ipv6" if args.qtype.upper() == "AAAA" else "ipv4"
    for _ in range(args.iterations):
        sock = socket.create_connection((args.packet_host, args.packet_port), timeout=args.connect_timeout)
        sock.settimeout(args.idle_timeout)
        sock.sendall(
            f'{{"protocol":"dns","host":"dns.packet","port":53,"family":"{family}"}}\n'.encode()
        )
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        resp_len = struct.unpack("!H", recv_exact(sock, 2))[0]
        data = recv_exact(sock, resp_len)
        sock.close()
        if len(data) < 2 or data[:2] != struct.pack("!H", query_id):
            raise RuntimeError("packet dns response id mismatch")
    return 0


def parse_first_dns_answer(data, expected_qtype):
    if len(data) < 12:
        raise RuntimeError("dns response too short")
    query_id = data[:2]
    cursor = 12
    while cursor < len(data):
        length = data[cursor]
        cursor += 1
        if length == 0:
            break
        cursor += length
    cursor += 4
    if cursor + 12 > len(data):
        raise RuntimeError("dns answer missing")
    if data[cursor] & 0xC0 != 0xC0:
        raise RuntimeError("dns answer compression unsupported")
    answer_type, answer_class, _ttl, rdlen = struct.unpack("!HHIH", data[cursor + 2:cursor + 12])
    if answer_class != 1:
        raise RuntimeError("dns answer is not inet class")
    if expected_qtype == "A":
        if answer_type != 1 or rdlen != 4:
            raise RuntimeError("dns answer is not ipv4 A")
        return query_id, socket.inet_ntoa(data[cursor + 12:cursor + 16])
    if answer_type != 28 or rdlen != 16:
        raise RuntimeError("dns answer is not ipv6 AAAA")
    return query_id, socket.inet_ntop(socket.AF_INET6, data[cursor + 12:cursor + 28])


def resolve_via_packet_dns(packet_host, packet_port, name, qtype, connect_timeout=15, idle_timeout=15):
    query_id, packet = build_dns_query(name, qtype)
    family = "ipv6" if qtype.upper() == "AAAA" else "ipv4"
    sock = socket.create_connection((packet_host, packet_port), timeout=connect_timeout)
    sock.settimeout(idle_timeout)
    sock.sendall(
        f'{{"protocol":"dns","host":"dns.packet","port":53,"family":"{family}"}}\n'.encode()
    )
    sock.sendall(struct.pack("!H", len(packet)) + packet)
    resp_len = struct.unpack("!H", recv_exact(sock, 2))[0]
    data = recv_exact(sock, resp_len)
    sock.close()
    response_id, answer = parse_first_dns_answer(data, qtype.upper())
    if response_id != struct.pack("!H", query_id):
        raise RuntimeError("packet dns response id mismatch")
    return answer


def run_packet_tcp_resolved(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    resolved_ip = resolve_via_packet_dns(
        args.packet_host, args.packet_port, parsed.hostname or "example.com", args.qtype,
        connect_timeout=args.connect_timeout, idle_timeout=args.idle_timeout,
    )
    for _ in range(args.iterations):
        last_error = None
        for _attempt in range(2):
            sock, host, _ = open_packet_http_connection(
                args.packet_host,
                args.packet_port,
                parsed,
                connect_timeout=args.connect_timeout,
                tls_timeout=args.tls_timeout,
                idle_timeout=args.idle_timeout,
                connect_host=resolved_ip,
            )
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: next-core-traffic-gen/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            sock.sendall(req)
            data = recv_http_response(
                sock,
                min_body_bytes=1,
                chunk_size=args.chunk_size,
                first_byte_timeout=args.first_byte_timeout,
                idle_timeout=args.idle_timeout,
            )
            sock.close()
            body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
            if body:
                last_error = None
                break
            last_error = RuntimeError("web page response body is empty")
        if last_error is not None:
            raise last_error
    return 0


def run_packet_download_resolved(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    resolved_ip = resolve_via_packet_dns(
        args.packet_host, args.packet_port, parsed.hostname or "example.com", args.qtype,
        connect_timeout=args.connect_timeout, idle_timeout=args.idle_timeout,
    )
    last_len = 0
    for _attempt in range(2):
        sock, host, _ = open_packet_http_connection(
            args.packet_host,
            args.packet_port,
            parsed,
            connect_timeout=args.connect_timeout,
            tls_timeout=args.tls_timeout,
            idle_timeout=args.idle_timeout,
            connect_host=resolved_ip,
        )
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: next-core-traffic-gen/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        sock.sendall(req)
        last_len = recv_http_download(
            sock,
            expected_bytes=args.expected_bytes,
            chunk_size=args.chunk_size,
            first_byte_timeout=args.first_byte_timeout,
            idle_timeout=args.idle_timeout,
        )
        sock.close()
        if last_len >= args.expected_bytes:
            return 0
    raise RuntimeError(f"download too small: {last_len} < {args.expected_bytes}")


def run_tcp_echo(args):
    for _ in range(args.iterations):
        sock = socks5_connect(args.proxy_host, args.proxy_port, args.target_host, args.target_port)
        payload = args.payload.encode()
        sock.sendall(payload)
        data = recv_exact(sock, len(payload))
        sock.close()
        if data != payload:
            raise RuntimeError("tcp echo payload mismatch")
    return 0


def run_udp(args):
    tcp_sock, udp_sock, relay_host, relay_port = socks5_udp_associate(args.proxy_host, args.proxy_port)
    host_bytes = args.target_host.encode()
    header = b"\x00\x00\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", args.target_port)
    for _ in range(args.iterations):
        udp_sock.sendto(header + args.payload.encode(), (relay_host, relay_port))
        data, _ = udp_sock.recvfrom(65535)
        if args.payload.encode() not in data:
            raise RuntimeError("udp response payload mismatch")
    tcp_sock.close()
    udp_sock.close()
    return 0


def run_dns(args):
    query_id, packet = build_dns_query(args.name, args.qtype)
    if args.proxy_host and args.proxy_port:
        tcp_sock, udp_sock, relay_host, relay_port = socks5_udp_associate(args.proxy_host, args.proxy_port)
        host_bytes = args.server_host.encode()
        header = b"\x00\x00\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", args.server_port)
        udp_sock.settimeout(10)
        for _ in range(args.iterations):
            udp_sock.sendto(header + packet, (relay_host, relay_port))
            data, _ = udp_sock.recvfrom(4096)
            data = socks5_strip_udp_header(data)
            if len(data) < 2:
                raise RuntimeError("dns over proxy response too short")
            if data[:2] != struct.pack("!H", query_id):
                raise RuntimeError("dns response id mismatch")
        tcp_sock.close()
        udp_sock.close()
        return 0

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(10)
    for _ in range(args.iterations):
        sock.sendto(packet, (args.server_host, args.server_port))
        data, _ = sock.recvfrom(4096)
        if data[:2] != struct.pack("!H", query_id):
            raise RuntimeError("dns response id mismatch")
    sock.close()
    return 0


def resolve_via_dns_server(server_host, server_port, name, qtype="A"):
    family = socket.AF_INET6 if ":" in server_host else socket.AF_INET
    query_id, packet = build_dns_query(name, qtype.upper())
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(10)
    sock.sendto(packet, (server_host, server_port))
    data, _ = sock.recvfrom(4096)
    sock.close()
    response_id, answer = parse_first_dns_answer(data, qtype.upper())
    if response_id != struct.pack("!H", query_id):
        raise RuntimeError("dns response id mismatch")
    return answer


def run_doh(args):
    parsed = urlparse(args.url)
    query_id, packet = build_dns_query(args.name, args.qtype)
    server_name = args.server_name or parsed.hostname or "dns.google"
    if args.proxy_host and args.proxy_port:
        sock, host, _ = open_http_connection(
            args.proxy_host,
            args.proxy_port,
            parsed,
            connect_timeout=args.connect_timeout,
            tls_timeout=args.tls_timeout,
            idle_timeout=args.idle_timeout,
            connect_host=args.connect_host,
            skip_cert_verify=args.skip_cert_verify,
            server_name=server_name,
        )
    else:
        host = parsed.hostname or "dns.google"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        sock = socket.create_connection((args.connect_host or host, port), timeout=args.connect_timeout)
        if parsed.scheme == "https":
            context = ssl._create_unverified_context() if args.skip_cert_verify else ssl.create_default_context()
            sock.settimeout(args.tls_timeout)
            sock = context.wrap_socket(sock, server_hostname=server_name)
        sock.settimeout(args.idle_timeout)
    path = parsed.path or "/dns-query"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    request = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {server_name}\r\n"
        "User-Agent: xun-traffic-gen/1.0\r\n"
        "Accept: application/dns-message\r\n"
        "Content-Type: application/dns-message\r\n"
        f"Content-Length: {len(packet)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode() + packet
    sock.sendall(request)
    data = recv_http_message(
        sock,
        chunk_size=args.chunk_size,
        timeout_first=args.first_byte_timeout,
        timeout_idle=args.idle_timeout,
    )
    sock.close()
    if b"\r\n\r\n" not in data:
        raise RuntimeError("doh response missing headers")
    header, body = data.split(b"\r\n\r\n", 1)
    status = header.split(b"\r\n", 1)[0]
    if b" 200 " not in status:
        raise RuntimeError(f"doh request failed: {status.decode(errors='ignore')}")
    if b"transfer-encoding: chunked" in header.lower():
        body = decode_chunked(body)
    if len(body) < 2 or body[:2] != struct.pack("!H", query_id):
        raise RuntimeError("doh response id mismatch")
    return 0


def run_dot(args):
    query_id, packet = build_dns_query(args.name, args.qtype)
    if args.proxy_host and args.proxy_port:
        tcp = socks5_connect(
            args.proxy_host,
            args.proxy_port,
            args.connect_host or args.server_host,
            args.server_port,
            connect_timeout=args.connect_timeout,
        )
    else:
        tcp = socket.create_connection((args.connect_host or args.server_host, args.server_port), timeout=args.connect_timeout)
    context = ssl.create_default_context()
    tcp.settimeout(args.tls_timeout)
    sock = context.wrap_socket(tcp, server_hostname=args.server_name or args.server_host)
    sock.settimeout(args.idle_timeout)
    framed = struct.pack("!H", len(packet)) + packet
    for _ in range(args.iterations):
        sock.sendall(framed)
        resp_len = struct.unpack("!H", recv_exact(sock, 2))[0]
        data = recv_exact(sock, resp_len)
        if data[:2] != struct.pack("!H", query_id):
            raise RuntimeError("dot response id mismatch")
    sock.close()
    return 0


def run_tcp_resolved(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    resolved_ip = resolve_via_dns_server(
        args.dns_host, args.dns_port, parsed.hostname or "example.com", args.qtype
    )
    for _ in range(args.iterations):
        last_error = None
        for _attempt in range(2):
            sock, host, _ = open_http_connection(
                args.proxy_host,
                args.proxy_port,
                parsed,
                connect_timeout=args.connect_timeout,
                tls_timeout=args.tls_timeout,
                idle_timeout=args.idle_timeout,
                connect_host=resolved_ip,
            )
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: next-core-traffic-gen/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            sock.sendall(req)
            data = recv_http_response(
                sock,
                min_body_bytes=1,
                chunk_size=args.chunk_size,
                first_byte_timeout=args.first_byte_timeout,
                idle_timeout=args.idle_timeout,
            )
            sock.close()
            body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
            if body:
                last_error = None
                break
            last_error = RuntimeError("web page response body is empty")
        if last_error is not None:
            raise last_error
    return 0


def run_download_resolved(args):
    parsed = urlparse(args.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    resolved_ip = resolve_via_dns_server(
        args.dns_host, args.dns_port, parsed.hostname or "example.com", args.qtype
    )
    last_len = 0
    for _attempt in range(2):
        sock, host, _ = open_http_connection(
            args.proxy_host,
            args.proxy_port,
            parsed,
            connect_timeout=args.connect_timeout,
            tls_timeout=args.tls_timeout,
            idle_timeout=args.idle_timeout,
            connect_host=resolved_ip,
        )
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: next-core-traffic-gen/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        sock.sendall(req)
        last_len = recv_http_download(
            sock,
            expected_bytes=args.expected_bytes,
            chunk_size=args.chunk_size,
            first_byte_timeout=args.first_byte_timeout,
            idle_timeout=args.idle_timeout,
        )
        sock.close()
        if last_len >= args.expected_bytes:
            return 0
    raise RuntimeError(f"download too small: {last_len} < {args.expected_bytes}")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    tcp = sub.add_parser("tcp")
    tcp.add_argument("--proxy-host", required=True)
    tcp.add_argument("--proxy-port", type=int, required=True)
    tcp.add_argument("--url", required=True)
    tcp.add_argument("--iterations", type=int, default=5)
    tcp.add_argument("--connect-timeout", type=float, default=15)
    tcp.add_argument("--tls-timeout", type=float, default=15)
    tcp.add_argument("--first-byte-timeout", type=float, default=10)
    tcp.add_argument("--idle-timeout", type=float, default=10)
    tcp.add_argument("--chunk-size", type=int, default=65536)

    download = sub.add_parser("download")
    download.add_argument("--proxy-host", required=True)
    download.add_argument("--proxy-port", type=int, required=True)
    download.add_argument("--url", required=True)
    download.add_argument("--expected-bytes", type=int, required=True)
    download.add_argument("--connect-timeout", type=float, default=20)
    download.add_argument("--tls-timeout", type=float, default=20)
    download.add_argument("--first-byte-timeout", type=float, default=20)
    download.add_argument("--idle-timeout", type=float, default=30)
    download.add_argument("--chunk-size", type=int, default=262144)

    packet_tcp = sub.add_parser("packet-tcp")
    packet_tcp.add_argument("--packet-host", required=True)
    packet_tcp.add_argument("--packet-port", type=int, required=True)
    packet_tcp.add_argument("--url", required=True)
    packet_tcp.add_argument("--iterations", type=int, default=5)
    packet_tcp.add_argument("--connect-timeout", type=float, default=15)
    packet_tcp.add_argument("--tls-timeout", type=float, default=15)
    packet_tcp.add_argument("--first-byte-timeout", type=float, default=10)
    packet_tcp.add_argument("--idle-timeout", type=float, default=10)
    packet_tcp.add_argument("--chunk-size", type=int, default=65536)

    packet_tcp_resolved = sub.add_parser("packet-tcp-resolved")
    packet_tcp_resolved.add_argument("--packet-host", required=True)
    packet_tcp_resolved.add_argument("--packet-port", type=int, required=True)
    packet_tcp_resolved.add_argument("--url", required=True)
    packet_tcp_resolved.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    packet_tcp_resolved.add_argument("--iterations", type=int, default=5)
    packet_tcp_resolved.add_argument("--connect-timeout", type=float, default=15)
    packet_tcp_resolved.add_argument("--tls-timeout", type=float, default=15)
    packet_tcp_resolved.add_argument("--first-byte-timeout", type=float, default=10)
    packet_tcp_resolved.add_argument("--idle-timeout", type=float, default=10)
    packet_tcp_resolved.add_argument("--chunk-size", type=int, default=65536)

    packet_download = sub.add_parser("packet-download")
    packet_download.add_argument("--packet-host", required=True)
    packet_download.add_argument("--packet-port", type=int, required=True)
    packet_download.add_argument("--url", required=True)
    packet_download.add_argument("--expected-bytes", type=int, required=True)
    packet_download.add_argument("--connect-timeout", type=float, default=20)
    packet_download.add_argument("--tls-timeout", type=float, default=20)
    packet_download.add_argument("--first-byte-timeout", type=float, default=20)
    packet_download.add_argument("--idle-timeout", type=float, default=30)
    packet_download.add_argument("--chunk-size", type=int, default=262144)

    packet_download_resolved = sub.add_parser("packet-download-resolved")
    packet_download_resolved.add_argument("--packet-host", required=True)
    packet_download_resolved.add_argument("--packet-port", type=int, required=True)
    packet_download_resolved.add_argument("--url", required=True)
    packet_download_resolved.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    packet_download_resolved.add_argument("--expected-bytes", type=int, required=True)
    packet_download_resolved.add_argument("--connect-timeout", type=float, default=20)
    packet_download_resolved.add_argument("--tls-timeout", type=float, default=20)
    packet_download_resolved.add_argument("--first-byte-timeout", type=float, default=20)
    packet_download_resolved.add_argument("--idle-timeout", type=float, default=30)
    packet_download_resolved.add_argument("--chunk-size", type=int, default=262144)

    packet_dns = sub.add_parser("packet-dns")
    packet_dns.add_argument("--packet-host", required=True)
    packet_dns.add_argument("--packet-port", type=int, required=True)
    packet_dns.add_argument("--name", default="example.com")
    packet_dns.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    packet_dns.add_argument("--iterations", type=int, default=5)
    packet_dns.add_argument("--connect-timeout", type=float, default=15)
    packet_dns.add_argument("--idle-timeout", type=float, default=15)

    tcp_resolved = sub.add_parser("tcp-resolved")
    tcp_resolved.add_argument("--proxy-host", required=True)
    tcp_resolved.add_argument("--proxy-port", type=int, required=True)
    tcp_resolved.add_argument("--dns-host", required=True)
    tcp_resolved.add_argument("--dns-port", type=int, required=True)
    tcp_resolved.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    tcp_resolved.add_argument("--url", required=True)
    tcp_resolved.add_argument("--iterations", type=int, default=5)
    tcp_resolved.add_argument("--connect-timeout", type=float, default=15)
    tcp_resolved.add_argument("--tls-timeout", type=float, default=15)
    tcp_resolved.add_argument("--first-byte-timeout", type=float, default=10)
    tcp_resolved.add_argument("--idle-timeout", type=float, default=10)
    tcp_resolved.add_argument("--chunk-size", type=int, default=65536)

    download_resolved = sub.add_parser("download-resolved")
    download_resolved.add_argument("--proxy-host", required=True)
    download_resolved.add_argument("--proxy-port", type=int, required=True)
    download_resolved.add_argument("--dns-host", required=True)
    download_resolved.add_argument("--dns-port", type=int, required=True)
    download_resolved.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    download_resolved.add_argument("--url", required=True)
    download_resolved.add_argument("--expected-bytes", type=int, required=True)
    download_resolved.add_argument("--connect-timeout", type=float, default=20)
    download_resolved.add_argument("--tls-timeout", type=float, default=20)
    download_resolved.add_argument("--first-byte-timeout", type=float, default=20)
    download_resolved.add_argument("--idle-timeout", type=float, default=30)
    download_resolved.add_argument("--chunk-size", type=int, default=262144)

    tcp_echo = sub.add_parser("tcp-echo")
    tcp_echo.add_argument("--proxy-host", required=True)
    tcp_echo.add_argument("--proxy-port", type=int, required=True)
    tcp_echo.add_argument("--target-host", required=True)
    tcp_echo.add_argument("--target-port", type=int, required=True)
    tcp_echo.add_argument("--payload", default="ping")
    tcp_echo.add_argument("--iterations", type=int, default=5)

    udp = sub.add_parser("udp")
    udp.add_argument("--proxy-host", required=True)
    udp.add_argument("--proxy-port", type=int, required=True)
    udp.add_argument("--target-host", required=True)
    udp.add_argument("--target-port", type=int, required=True)
    udp.add_argument("--payload", default="ping")
    udp.add_argument("--iterations", type=int, default=5)

    dns = sub.add_parser("dns")
    dns.add_argument("--proxy-host")
    dns.add_argument("--proxy-port", type=int)
    dns.add_argument("--server-host", required=True)
    dns.add_argument("--server-port", type=int, required=True)
    dns.add_argument("--name", default="example.com")
    dns.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    dns.add_argument("--iterations", type=int, default=5)

    doh = sub.add_parser("doh")
    doh.add_argument("--proxy-host")
    doh.add_argument("--proxy-port", type=int)
    doh.add_argument("--url", required=True)
    doh.add_argument("--name", default="example.com")
    doh.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    doh.add_argument("--connect-timeout", type=float, default=15)
    doh.add_argument("--tls-timeout", type=float, default=15)
    doh.add_argument("--first-byte-timeout", type=float, default=10)
    doh.add_argument("--idle-timeout", type=float, default=10)
    doh.add_argument("--chunk-size", type=int, default=65536)
    doh.add_argument("--connect-host")
    doh.add_argument("--server-name")
    doh.add_argument("--skip-cert-verify", action="store_true")

    dot = sub.add_parser("dot")
    dot.add_argument("--proxy-host")
    dot.add_argument("--proxy-port", type=int)
    dot.add_argument("--server-host", required=True)
    dot.add_argument("--server-port", type=int, required=True)
    dot.add_argument("--server-name")
    dot.add_argument("--name", default="example.com")
    dot.add_argument("--qtype", choices=["A", "AAAA"], default="A")
    dot.add_argument("--iterations", type=int, default=5)
    dot.add_argument("--connect-timeout", type=float, default=15)
    dot.add_argument("--tls-timeout", type=float, default=15)
    dot.add_argument("--idle-timeout", type=float, default=10)
    dot.add_argument("--connect-host")

    args = parser.parse_args()
    start = time.time()
    if args.command == "tcp":
        code = run_tcp(args)
    elif args.command == "packet-tcp":
        code = run_packet_tcp(args)
    elif args.command == "packet-tcp-resolved":
        code = run_packet_tcp_resolved(args)
    elif args.command == "tcp-resolved":
        code = run_tcp_resolved(args)
    elif args.command == "tcp-echo":
        code = run_tcp_echo(args)
    elif args.command == "download":
        code = run_download(args)
    elif args.command == "packet-download":
        code = run_packet_download(args)
    elif args.command == "packet-download-resolved":
        code = run_packet_download_resolved(args)
    elif args.command == "packet-dns":
        code = run_packet_dns(args)
    elif args.command == "download-resolved":
        code = run_download_resolved(args)
    elif args.command == "udp":
        code = run_udp(args)
    elif args.command == "doh":
        code = run_doh(args)
    elif args.command == "dot":
        code = run_dot(args)
    else:
        code = run_dns(args)
    elapsed = time.time() - start
    print(f"{args.command} finished in {elapsed:.3f}s")
    return code


if __name__ == "__main__":
    sys.exit(main())
