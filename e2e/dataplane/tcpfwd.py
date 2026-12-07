#!/usr/bin/env python3
"""Minimal TCP forwarder: tcpfwd.py LISTEN_IP:PORT TARGET_IP:PORT [...].

The compose Postgres/Redis publish only on 127.0.0.1, which a network
namespace cannot reach. The data-plane E2E forwards the bridge address to
them with this helper (no socat dependency).
"""
import asyncio
import sys


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


async def handle(target, reader, writer):
    host, port = target
    try:
        up_reader, up_writer = await asyncio.open_connection(host, port)
    except OSError:
        writer.close()
        return
    await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))


async def main(specs):
    servers = []
    for spec in specs:
        listen, target = spec.split("=", 1)
        lh, lp = listen.rsplit(":", 1)
        th, tp = target.rsplit(":", 1)
        servers.append(await asyncio.start_server(
            lambda r, w, t=(th, int(tp)): handle(t, r, w), lh, int(lp), reuse_address=True))
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
