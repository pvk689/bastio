#!/usr/bin/env python3
"""Test-only TCP/UDP listener and probe used by the data-plane E2E scenario.

`serve` runs a tiny echo server bound to one address; `probe` connects/sends
and prints OK. Keeping the listener and the probe in one file means the test
does not depend on netcat being installed.
"""
import argparse
import socket
import sys


def parse_endpoint(value):
    host, port = value.rsplit(":", 1)
    # Bracketed IPv6 as in [2001:db8::10]:44443
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


def serve(args):
    host, port = parse_endpoint(args.endpoint)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    if args.udp:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        while True:
            _, peer = sock.recvfrom(1024)
            sock.sendto(b"OK\n", peer)
    else:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(16)
        while True:
            conn, _ = sock.accept()
            try:
                conn.sendall(b"OK\n")
            finally:
                conn.close()


def probe(args):
    host, port = parse_endpoint(args.endpoint)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        if args.udp:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(args.timeout)
                sock.sendto(b"PING", (host, port))
                data, _ = sock.recvfrom(64)
        else:
            with socket.create_connection((host, port), timeout=args.timeout) as sock:
                sock.settimeout(args.timeout)
                data = sock.recv(64)
        if data != b"OK\n":
            print(f"unexpected reply {data!r}", file=sys.stderr)
            return 1
        print("OK")
        return 0
    except (OSError, TimeoutError) as exc:
        print(f"probe {args.endpoint} failed: {exc}", file=sys.stderr)
        return 1


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "probe"):
        p = sub.add_parser(name)
        p.add_argument("--udp", action="store_true", help="UDP instead of TCP")
        p.add_argument("endpoint", help="IP:PORT")
        if name == "probe":
            p.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args()
    return serve(args) if args.command == "serve" else probe(args)


if __name__ == "__main__":
    sys.exit(main())
