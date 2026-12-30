"""A tiny HTTPS (CONNECT) proxy that runs outside the VPN, so Gluetun Speed Guard can test
the line without it. It only reaches the hosts in ALLOWED_HOSTS, so it is not an open proxy.
"""
import asyncio
import os

ALLOWED = {h.strip().lower() for h in os.environ.get(
    "ALLOWED_HOSTS", "1.1.1.1,speed.cloudflare.com,cachefly.cachefly.net,proof.ovh.net,fra-de-ping.vultr.com,"
    "lon.download.datapacket.com,fsn1-speed.hetzner.com,scaleway.testdebit.info").split(",") if h.strip()}
PORT = int(os.environ.get("PORT", "8899"))


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (OSError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


async def handle(reader, writer):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        method, target, _ = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        host, _, port = target.rpartition(":")
        if method != "CONNECT" or port != "443" or host.lower() not in ALLOWED:
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return writer.close()
        up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, 443), 10)
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        return writer.close()
    writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
    await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
