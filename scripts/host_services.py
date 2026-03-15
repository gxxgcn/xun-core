#!/usr/bin/env python3
import argparse
import os
import socket
import socketserver
import struct
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


class ReusableUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True


class EchoTcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65535)
            if not data:
                break
            self.request.sendall(data)


class EchoUdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def build_dns_response(query: bytes, answer_ip: str, answer_ipv6: str) -> bytes:
    if len(query) < 12:
        raise ValueError("dns packet too short")
    query_id = query[:2]
    flags = b"\x81\x80"
    qdcount = query[4:6]
    ancount = qdcount
    nscount = b"\x00\x00"
    arcount = b"\x00\x00"
    offset = 12
    while offset < len(query):
        length = query[offset]
        offset += 1
        if length == 0:
            break
        offset += length
    if offset + 4 > len(query):
        raise ValueError("dns question truncated")
    question = query[12:offset + 4]
    qtype = struct.unpack("!H", query[offset:offset + 2])[0]
    if qtype == 28:
        answer = (
            b"\xc0\x0c"
            + b"\x00\x1c"
            + b"\x00\x01"
            + struct.pack("!I", 60)
            + b"\x00\x10"
            + socket.inet_pton(socket.AF_INET6, answer_ipv6)
        )
    else:
        answer = (
            b"\xc0\x0c"
            + b"\x00\x01"
            + b"\x00\x01"
            + struct.pack("!I", 60)
            + b"\x00\x04"
            + socket.inet_aton(answer_ip)
        )
    return query_id + flags + qdcount + ancount + nscount + arcount + question + answer


class DnsUdpHandler(socketserver.BaseRequestHandler):
    answer_ip = "127.0.0.1"
    answer_ipv6 = "::1"

    def handle(self):
        data, sock = self.request
        try:
            response = build_dns_response(data, self.answer_ip, self.answer_ipv6)
            sock.sendto(response, self.client_address)
        except Exception:
            return


def serve_http(port: int, root: str, bind_host: str):
    root_path = Path(root).resolve()
    ensure_download_fixtures(root_path)

    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(root_path), **kwargs)

    server_cls = ThreadingHTTPServer
    if ":" in bind_host:
        class ThreadingHTTPServerV6(ThreadingHTTPServer):
            address_family = socket.AF_INET6
        server_cls = ThreadingHTTPServerV6

    with server_cls((bind_host, port), Handler) as server:
        server.serve_forever()


def ensure_download_fixtures(root_path: Path):
    downloads_dir = root_path / "downloads"
    downloads_dir.mkdir(parents=True, exist_ok=True)
    fixtures = {
        "small.bin": 33,
        "medium.bin": 195,
        "medium-10m.bin": 10 * 1024 * 1024,
        "large-100m.bin": 100 * 1024 * 1024,
    }
    for name, size in fixtures.items():
        ensure_file_size(downloads_dir / name, size)


def ensure_file_size(path: Path, size: int):
    if path.exists() and path.stat().st_size == size:
        return
    with path.open("wb") as handle:
        remaining = size
        chunk = b"\0" * min(1024 * 1024, size if size > 0 else 1)
        while remaining > 0:
            to_write = min(len(chunk), remaining)
            handle.write(chunk[:to_write])
            remaining -= to_write


def serve_tcp_echo(port: int):
    with ReusableTCPServer(("127.0.0.1", port), EchoTcpHandler) as server:
        server.serve_forever()


def serve_udp_echo(port: int):
    with ReusableUDPServer(("127.0.0.1", port), EchoUdpHandler) as server:
        server.serve_forever()


def serve_dns(port: int, answer_ip: str, answer_ipv6: str):
    handler = type(
        "ConfiguredDnsUdpHandler",
        (DnsUdpHandler,),
        {"answer_ip": answer_ip, "answer_ipv6": answer_ipv6},
    )
    with ReusableUDPServer(("127.0.0.1", port), handler) as server:
        server.serve_forever()


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    http = sub.add_parser("http")
    http.add_argument("--port", type=int, required=True)
    http.add_argument("--root", required=True)
    http.add_argument("--bind-host", default="127.0.0.1")

    tcp_echo = sub.add_parser("tcp-echo")
    tcp_echo.add_argument("--port", type=int, required=True)

    udp_echo = sub.add_parser("udp-echo")
    udp_echo.add_argument("--port", type=int, required=True)

    dns = sub.add_parser("dns")
    dns.add_argument("--port", type=int, required=True)
    dns.add_argument("--answer-ip", default=os.environ.get("HOST_SERVICE_DNS_IP", "127.0.0.1"))
    dns.add_argument("--answer-ipv6", default=os.environ.get("HOST_SERVICE_DNS_IPV6", "::1"))

    args = parser.parse_args()
    if args.command == "http":
        serve_http(args.port, args.root, args.bind_host)
    elif args.command == "tcp-echo":
        serve_tcp_echo(args.port)
    elif args.command == "udp-echo":
        serve_udp_echo(args.port)
    else:
        serve_dns(args.port, args.answer_ip, args.answer_ipv6)


if __name__ == "__main__":
    main()
