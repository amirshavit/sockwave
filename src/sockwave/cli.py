import asyncio
import base64
import hashlib
import ipaddress
import logging
import secrets
import ssl
import struct
import sys
from enum import IntEnum

HANDSHAKE_TIMEOUT = 10
PING_INTERVAL = 30
PING_TIMEOUT = 10
CHUNK = 65535
MAX_MESSAGE = 64
RETRY_MIN = 1
RETRY_MAX = 30
MIN_KEY_BYTES = 16
DEFAULT_PORT = 2507
LOOPBACK = "127.0.0.1"

log = logging.getLogger("sockwave")
connectors: dict[bytes, "StreamWriter"] = {}
pending: dict[int, tuple[bytes, asyncio.Future]] = {}


class Message(IntEnum):
    CONTROL = 1
    OPEN = 2
    DATA = 3
    FAIL = 4
    REQUEST = 5
    OK = 6
    ERROR = 7
    PING = 8
    PONG = 9


class Error(IntEnum):
    INVALID = 1
    DUPLICATE_KEY = 2
    UNKNOWN_KEY = 3
    TIMEOUT = 4
    TARGET_UNAVAILABLE = 5


class RelayError(Exception):
    pass


class StreamProtocol(asyncio.Protocol):
    def __init__(self, reader: asyncio.StreamReader):
        self.reader = reader
        self.transport = None
        self.exception = None
        self.paused = asyncio.Event()
        self.paused.set()

    def connection_made(self, transport):
        self.transport = transport

    def data_received(self, data: bytes):
        self.reader.feed_data(data)

    def eof_received(self):
        self.reader.feed_eof()
        return False

    def connection_lost(self, exc):
        self.exception = exc
        if exc:
            self.reader.set_exception(exc)
        else:
            self.reader.feed_eof()
        self.paused.set()

    def pause_writing(self):
        self.paused.clear()

    def resume_writing(self):
        self.paused.set()

    async def drain(self):
        await self.paused.wait()
        if self.exception:
            raise ConnectionError("connection lost") from self.exception

    def set_transport(self, transport):
        self.transport = transport


class StreamWriter:
    def __init__(self, protocol: StreamProtocol):
        self.protocol = protocol

    @property
    def transport(self):
        return self.protocol.transport

    def write(self, data: bytes):
        self.transport.write(data)

    async def drain(self):
        await self.protocol.drain()

    def close(self):
        if self.transport is not None and not self.transport.is_closing():
            self.transport.close()

    def is_closing(self) -> bool:
        return self.transport is None or self.transport.is_closing()

    def can_write_eof(self) -> bool:
        return self.transport is not None and self.transport.can_write_eof()

    def write_eof(self):
        if self.transport is not None:
            self.transport.write_eof()

    def get_extra_info(self, name: str, default=None):
        if self.transport is None:
            return default
        return self.transport.get_extra_info(name, default)


async def open_connection(host: str, port: int):
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    protocol = StreamProtocol(reader)
    await loop.create_connection(lambda: protocol, host, port)
    return reader, StreamWriter(protocol)


def parse_port(text: str) -> int:
    if not (text.isascii() and text.isdigit()) or not 1 <= int(text) <= 65535:
        raise ValueError(f"invalid port: {text!r}")
    return int(text)


def check_ipv6(host: str) -> str:
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        raise ValueError(f"invalid IPv6 address: {host!r}") from None
    return host


def addr(
    text: str, default_port: int | None = None, default_host: str = LOOPBACK
) -> tuple[str, int]:
    text = text.strip()
    if not text:
        raise ValueError("empty address")

    if text.startswith("["):
        host, bracket, rest = text[1:].partition("]")
        if not bracket:
            raise ValueError(f"invalid address (missing ']'): {text}")
        check_ipv6(host)
        if not rest:
            port = None
        elif rest.startswith(":"):
            port = parse_port(rest[1:])
        else:
            raise ValueError(f"invalid address: {text}")
    elif text.count(":") > 1:
        host, port = check_ipv6(text), None
    elif ":" in text:
        host, _, port_text = text.partition(":")
        if not host:
            raise ValueError(f"invalid address (missing host): {text}")
        port = parse_port(port_text)
    elif text.isascii() and text.isdigit():
        host, port = default_host, parse_port(text)
    else:
        host, port = text, None

    if port is None:
        if default_port is None:
            raise ValueError(f"missing port in address: {text}")
        port = default_port
    return host, port


def fmt(endpoint: tuple[str, int]) -> str:
    host, port = endpoint
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def close(*conns):
    for conn in conns:
        if conn:
            try:
                conn[1].close()
            except Exception:
                pass


def check_key(key: str) -> None:
    try:
        raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    except ValueError:
        raw = b""
    if len(raw) < MIN_KEY_BYTES:
        raise ValueError("invalid key; generate one with: sockwave keygen")


def digest(label: bytes, key: str) -> bytes:
    return hashlib.sha256(label + key.encode()).digest()


async def send_message(w, msg: Message, payload: bytes = b""):
    if len(payload) > MAX_MESSAGE:
        raise ValueError("payload too large")
    w.write(struct.pack("!BI", int(msg), len(payload)) + payload)
    await w.drain()


async def send_error(w, code: Error):
    await send_message(w, Message.ERROR, bytes([int(code)]))


async def read_message(r) -> tuple[Message, bytes]:
    header = await r.readexactly(5)
    msg, length = struct.unpack("!BI", header)
    if length > MAX_MESSAGE:
        raise ValueError("message too large")
    payload = await r.readexactly(length)
    try:
        return Message(msg), payload
    except ValueError as e:
        raise ValueError(f"unknown message type: {msg}") from e


async def response(r):
    msg, payload = await read_message(r)
    if msg == Message.ERROR:
        if len(payload) != 1:
            raise ValueError("invalid error response")
        try:
            code = Error(payload[0])
        except ValueError as e:
            raise ValueError(f"unknown error code: {payload[0]}") from e
        raise RelayError(code.name.lower())
    if msg != Message.OK:
        raise ValueError(f"unexpected relay response: {msg.name}")


async def request(relay: tuple[str, int], msg: Message, payload: bytes):
    conn = await open_connection(*relay)
    try:
        await send_message(conn[1], msg, payload)
    except BaseException:
        close(conn)
        raise
    return conn


def context(key: str, server: bool) -> ssl.SSLContext:
    psk = digest(b"psk", key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if server:

        def server_cb(identity: str | None) -> bytes | None:
            if identity is not None and identity != "sockwave":
                return None
            return psk

        ctx.set_psk_server_callback(server_cb)
    else:
        ctx.set_psk_client_callback(lambda hint: ("sockwave", psk))
    return ctx


async def secure(conn, key: str, server: bool):
    r, w = conn
    protocol = w.protocol
    loop = asyncio.get_running_loop()

    await w.drain()

    async with asyncio.timeout(HANDSHAKE_TIMEOUT):
        transport = await loop.start_tls(
            w.transport,
            protocol,
            context(key, server),
            server_side=server,
            ssl_handshake_timeout=HANDSHAKE_TIMEOUT,
        )

    if transport is None:
        raise ConnectionError("TLS upgrade failed")

    protocol.set_transport(transport)
    return r, w


async def tunnel(local, remote):
    (lr, lw), (rr, rw) = local, remote

    async def up():
        while data := await lr.read(CHUNK):
            log.debug("UP: %d bytes", len(data))
            rw.write(len(data).to_bytes(2, "big") + data)
            await rw.drain()
        log.info("UP: local EOF")
        rw.write(b"\0\0")
        await rw.drain()

    async def down(up_task: asyncio.Task):
        try:
            while True:
                try:
                    header = await rr.readexactly(2)
                except asyncio.IncompleteReadError as e:
                    if e.partial:
                        raise ValueError("truncated frame header") from e
                    log.info("DOWN: remote EOF")
                    up_task.cancel()
                    return

                size = int.from_bytes(header, "big")
                if size == 0:
                    log.info("DOWN: remote half-close")
                    if lw.can_write_eof():
                        lw.write_eof()
                    return

                if size > CHUNK:
                    raise ValueError(f"frame too large: {size}")

                data = await rr.readexactly(size)
                log.debug("DOWN: %d bytes", len(data))
                lw.write(data)
                await lw.drain()
        except (ConnectionError, OSError, asyncio.CancelledError):
            up_task.cancel()
            raise

    async with asyncio.TaskGroup() as tg:
        up_task = tg.create_task(up())
        tg.create_task(down(up_task))


async def bridge(local, relay: tuple[str, int], msg: Message, payload: bytes, key: str):
    server = msg == Message.DATA
    remote = None
    tag = payload[:4].hex() if len(payload) >= 4 else "????"
    try:
        remote = await request(relay, msg, payload)
        if not server:
            await response(remote[0])
        remote = await secure(remote, key, server)
        log.info("[%s] tunnel up", tag)
        await tunnel(local, remote)
    except Exception as e:
        log.warning("[%s] %s failed: %r", tag, msg.name.lower(), e)
    finally:
        close(local, remote)
        log.info("[%s] tunnel closed", tag)


async def pipe(a, b):
    async def pump(name: str, r, w):
        try:
            while data := await r.read(CHUNK):
                log.debug("relay %s: forwarding %d bytes", name, len(data))
                w.write(data)
                await w.drain()
            log.debug("relay %s: EOF", name)
            if w.can_write_eof():
                try:
                    w.write_eof()
                except OSError:
                    pass
        except OSError as e:
            log.debug("relay %s: peer disconnected: %r", name, e)
            close(a, b)
        except asyncio.CancelledError:
            raise

    async with asyncio.TaskGroup() as tg:
        tg.create_task(pump("listener->connector", a[0], b[1]))
        tg.create_task(pump("connector->listener", b[0], a[1]))


def claim(kid: bytes, cid: int):
    entry = pending.get(cid)
    if entry is None:
        return None
    owner, fut = entry
    if owner == kid and not fut.done():
        pending.pop(cid, None)
        return fut
    return None


async def control(kid: bytes, r, w):
    connectors[kid] = w
    log.info("[%s] connector registered", kid[:4].hex())
    try:
        await send_message(w, Message.OK)
        while True:
            msg, payload = await read_message(r)
            if msg == Message.PING and not payload:
                await send_message(w, Message.PONG)
            else:
                raise ValueError(f"invalid control message: {msg.name}")
    finally:
        if connectors.get(kid) is w:
            del connectors[kid]

        for cid, (owner, fut) in list(pending.items()):
            if owner == kid and not fut.done():
                pending.pop(cid, None)
                fut.set_exception(ConnectionError("connector disconnected"))

        log.info("[%s] connector unregistered", kid[:4].hex())


async def handle_open(kid: bytes, r, w):
    connector = connectors.get(kid)
    if connector is None:
        await send_error(w, Error.UNKNOWN_KEY)
        return

    cid = secrets.randbits(64)
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    pending[cid] = (kid, fut)

    try:
        await send_message(connector, Message.REQUEST, cid.to_bytes(8, "big"))

        async with asyncio.timeout(HANDSHAKE_TIMEOUT):
            peer = await fut
    except TimeoutError:
        pending.pop(cid, None)
        if not fut.done():
            fut.cancel()
        await send_error(w, Error.TIMEOUT)
        return
    except ConnectionError:
        pending.pop(cid, None)
        if not fut.done():
            fut.cancel()
        await send_error(w, Error.TARGET_UNAVAILABLE)
        return
    except BaseException:
        pending.pop(cid, None)
        if not fut.done():
            fut.cancel()
        raise
    else:
        pending.pop(cid, None)

    log.info("[%s] paired id=%x", kid[:4].hex(), cid)

    try:
        await send_message(w, Message.OK)
        await pipe((r, w), peer)
    finally:
        close(peer)
        log.info("[%s] closed id=%x", kid[:4].hex(), cid)


async def relay_handler(r, w):
    peer = w.get_extra_info("peername")
    keep = False

    try:
        async with asyncio.timeout(HANDSHAKE_TIMEOUT):
            msg, payload = await read_message(r)

        if len(payload) < 32:
            await send_error(w, Error.INVALID)
            return

        kid, rest = payload[:32], payload[32:]

        match msg, len(kid), len(rest):
            case Message.CONTROL, 32, 0:
                if kid in connectors:
                    await send_error(w, Error.DUPLICATE_KEY)
                else:
                    await control(kid, r, w)

            case Message.OPEN, 32, 0:
                await handle_open(kid, r, w)

            case Message.DATA, 32, 8:
                cid = int.from_bytes(rest, "big")
                if fut := claim(kid, cid):
                    fut.set_result((r, w))
                    keep = True
                else:
                    await send_error(w, Error.INVALID)

            case Message.FAIL, 32, 8:
                cid = int.from_bytes(rest, "big")
                if fut := claim(kid, cid):
                    fut.set_exception(ConnectionError("target unavailable"))
                    await send_message(w, Message.OK)
                else:
                    await send_error(w, Error.INVALID)

            case _:
                await send_error(w, Error.INVALID)

    except asyncio.IncompleteReadError as e:
        if e.partial:
            log.warning("connection from %s: incomplete message", peer)
        else:
            log.debug("connection from %s: disconnected", peer)

    except (ConnectionResetError, BrokenPipeError) as e:
        log.debug("connection from %s: disconnected: %r", peer, e)

    except Exception as e:
        log.warning("connection from %s failed: %r", peer, e)

    finally:
        if not keep:
            try:
                w.close()
            except Exception:
                pass


async def run_relay(bind: tuple[str, int]):
    server = await asyncio.start_server(relay_handler, *bind)
    log.info("relay listening on %s", fmt(bind))

    async with server:
        await server.serve_forever()


async def notify_fail(relay: tuple[str, int], kid: bytes, cid: bytes, tag: str):
    conn = None
    try:
        conn = await request(relay, Message.FAIL, kid + cid)
        await response(conn[0])
    except Exception as e:
        log.warning("[%s] fail notice failed: %r", tag, e)
    finally:
        close(conn)


async def serve(relay: tuple[str, int], key: str, handler):
    check_key(key)

    kid = digest(b"id", key)
    tasks: set[asyncio.Task] = set()
    delay = RETRY_MIN

    async def heartbeat(w, pong: asyncio.Event):
        while True:
            await asyncio.sleep(PING_INTERVAL)
            pong.clear()
            await send_message(w, Message.PING)
            try:
                await asyncio.wait_for(pong.wait(), timeout=PING_TIMEOUT)
            except TimeoutError:
                raise ConnectionError(
                    f"relay heartbeat timed out after {PING_TIMEOUT}s"
                ) from None

    async def receive(r, pong: asyncio.Event):
        while True:
            msg, payload = await read_message(r)
            if msg == Message.PONG and not payload:
                pong.set()
                continue
            if msg != Message.REQUEST or len(payload) != 8:
                raise ValueError(f"invalid control message: {msg.name}")
            task = asyncio.create_task(handler(payload))
            tasks.add(task)
            task.add_done_callback(tasks.discard)

    while True:
        conn = None
        try:
            conn = await request(relay, Message.CONTROL, kid)
            await response(conn[0])
            log.info("connected to relay %s", fmt(relay))
            delay = RETRY_MIN

            pong = asyncio.Event()
            async with asyncio.TaskGroup() as tg:
                tg.create_task(heartbeat(conn[1], pong))
                tg.create_task(receive(conn[0], pong))

        except Exception as e:
            log.warning("relay connection failed: %r", e)
        finally:
            close(conn)
            for t in list(tasks):
                t.cancel()
            tasks.clear()

        log.info("retrying in %ds", delay)
        await asyncio.sleep(delay)
        delay = min(delay * 2, RETRY_MAX)


async def run_connect(target: tuple[str, int], relay: tuple[str, int], key: str):
    check_key(key)

    kid = digest(b"id", key)

    async def handle(cid: bytes):
        tag = cid.hex()[:8]
        try:
            local = await open_connection(*target)
        except OSError as e:
            log.warning("[%s] cannot reach target %s: %r", tag, fmt(target), e)
            await notify_fail(relay, kid, cid, tag)
            return

        await bridge(local, relay, Message.DATA, kid + cid, key)

    await serve(relay, key, handle)


async def run_listen(local: tuple[str, int], relay: tuple[str, int], key: str):
    check_key(key)

    kid = digest(b"id", key)

    async def handle(r, w):
        peer = w.get_extra_info("peername")
        log.info("client %s connected", peer)
        await bridge((r, w), relay, Message.OPEN, kid, key)

    server = await asyncio.start_server(handle, *local)
    log.info("listening on %s", fmt(local))

    async with server:
        await server.serve_forever()


async def main():
    match sys.argv[1:]:
        case ["keygen"]:
            print(secrets.token_urlsafe(32))

        case ["relay", bind]:
            await run_relay(addr(bind, DEFAULT_PORT))

        case ["connect", target, "through", relay, "key", key] if key:
            await run_connect(addr(target), addr(relay, DEFAULT_PORT), key)

        case ["listen", local, "through", relay, "key", key] if key:
            await run_listen(addr(local), addr(relay, DEFAULT_PORT), key)

        case _:
            sys.exit(
                "usage:\n"
                "  sockwave keygen\n"
                "  sockwave relay ADDR[:PORT]\n"
                "  sockwave connect [ADDR:]PORT through ADDR[:PORT] key KEY\n"
                "  sockwave listen  [ADDR:]PORT through ADDR[:PORT] key KEY\n"
            )


def cli():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
    )
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    except ValueError as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    cli()
