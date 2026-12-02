"""No-proxy, no-redirect HTTPS with validated DNS answers pinned to the socket."""

from __future__ import annotations

import dataclasses
import http.client
import io
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit, unquote

from .errors import SafeError

MAX_METADATA_BYTES = 1024 * 1024
USER_AGENT = "SeafileColdstore/0.1 (operator-authorized client)"
_DNS_SLOTS = threading.BoundedSemaphore(2)


class Deadline:
    def __init__(self, seconds):
        if (
            not isinstance(seconds, (int, float))
            or isinstance(seconds, bool)
            or not 0 < seconds <= 7200
        ):
            raise SafeError("INVALID_DEADLINE")
        self.end = time.monotonic() + seconds

    def remaining(self):
        value = self.end - time.monotonic()
        if value <= 0:
            raise SafeError("DEADLINE_EXCEEDED")
        return value


def _addresses(host, port, deadline, allow_private):
    if not _DNS_SLOTS.acquire(blocking=False):
        raise SafeError("DNS_BUSY")
    result = queue.Queue(maxsize=1)

    def resolve():
        try:
            result.put(
                socket.getaddrinfo(
                    host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
                )
            )
        except Exception:
            result.put(None)
        finally:
            _DNS_SLOTS.release()

    threading.Thread(target=resolve, name="coldstore-dns", daemon=True).start()
    try:
        rows = result.get(timeout=deadline.remaining())
    except queue.Empty:
        raise SafeError("DNS_TIMEOUT") from None
    if not rows or len(rows) > 64:
        raise SafeError("DNS_REJECTED")
    checked = []
    for family, socktype, proto, cname, address in rows:
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise SafeError("DNS_REJECTED")
        try:
            ip = ipaddress.ip_address(address[0])
        except ValueError:
            raise SafeError("DNS_REJECTED") from None
        test = (
            ip.ipv4_mapped
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
            else ip
        )
        if (
            test.is_multicast
            or test.is_unspecified
            or test.is_reserved
            or (not allow_private and not test.is_global)
        ):
            raise SafeError("PRIVATE_NETWORK_REJECTED")
        checked.append((family, socktype, proto, address))
    return checked


class _DeadlineReader(io.RawIOBase):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        self.owner.refs += 1

    def readable(self):
        return True

    def readinto(self, buffer):
        self.owner.raw.settimeout(self.owner.deadline.remaining())
        return self.owner.raw.recv_into(buffer)

    def close(self):
        if not self.closed:
            self.owner.refs -= 1
            self.owner.finish_close()
        super().close()


class _DeadlineSocket:
    def __init__(self, raw, deadline):
        self.raw, self.deadline, self.refs, self.closing = raw, deadline, 0, False

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def makefile(self, mode, *args, **kwargs):
        if mode != "rb":
            raise SafeError("UNSUPPORTED_SOCKET_MODE")
        return io.BufferedReader(_DeadlineReader(self))

    def sendall(self, data):
        view = memoryview(data)
        while view:
            self.raw.settimeout(self.deadline.remaining())
            count = self.raw.send(view[:65536])
            if not count:
                raise SafeError("CONNECTION_CLOSED")
            view = view[count:]

    def finish_close(self):
        if self.closing and self.refs == 0:
            self.raw.close()

    def close(self):
        self.closing = True
        self.finish_close()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, origin, timeout=60, deadline=None):
        self.origin = origin
        self.deadline = deadline or Deadline(timeout)
        super().__init__(
            origin.host,
            origin.port,
            timeout=self.deadline.remaining(),
            context=ssl.create_default_context(),
        )

    def connect(self):
        answers = _addresses(
            self.origin.host,
            self.origin.port,
            self.deadline,
            self.origin.allow_private_network,
        )
        for family, socktype, proto, address in answers:
            raw = socket.socket(family, socktype, proto)
            try:
                raw.settimeout(self.deadline.remaining())
                # address is numeric from the one validated resolver result;
                # no second DNS resolution occurs in this connection path.
                raw.connect(address)
                raw.settimeout(self.deadline.remaining())
                tls = self._context.wrap_socket(raw, server_hostname=self.origin.host)
                self.sock = _DeadlineSocket(tls, self.deadline)
                return
            except SafeError:
                raw.close()
                raise
            except (OSError, ssl.SSLError):
                raw.close()
        raise SafeError("TLS_CONNECTION_FAILED")


@dataclasses.dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int
    allow_private_network: bool = dataclasses.field(default=False, compare=False)

    @property
    def url(self):
        host = "[" + self.host + "]" if ":" in self.host else self.host
        return "https://" + host + (":" + str(self.port) if self.port != 443 else "")

    @classmethod
    def parse(cls, url, allow_private_network=False):
        try:
            if (
                not isinstance(url, str)
                or len(url) > 16384
                or not url.isascii()
                or "\\" in url
                or any(ord(c) <= 32 or ord(c) == 127 for c in url)
            ):
                raise ValueError()
            p = urlsplit(url)
            host = p.hostname
            if (
                p.scheme != "https"
                or not host
                or p.username is not None
                or p.password is not None
                or p.fragment
            ):
                raise ValueError()
            port = 443 if p.port is None else p.port
            if not 1 <= port <= 65535 or host.endswith(".") or "%" in host:
                raise ValueError()
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if (
                    len(host) > 253
                    or not re.fullmatch(r"[A-Za-z0-9.-]+", host)
                    or any(
                        not x or len(x) > 63 or x.startswith("-") or x.endswith("-")
                        for x in host.split(".")
                    )
                ):
                    raise ValueError()
            if type(allow_private_network) is not bool:
                raise ValueError()
            return cls("https", host.lower(), port, allow_private_network)
        except (ValueError, TypeError, AttributeError):
            raise SafeError("UNSAFE_ENDPOINT") from None

    def connect(self, timeout=60):
        return PinnedHTTPSConnection(self, timeout=timeout)


def validate_link(url, cfg, action):
    expected = Origin.parse(cfg.origin, allow_private_network=cfg.allow_private_network)
    parsed = Origin.parse(url, allow_private_network=cfg.allow_private_network)
    if parsed != expected:
        raise SafeError("LINK_ORIGIN_REJECTED")
    p = urlsplit(url)
    if "//" in p.path or any(x in (".", "..") for x in p.path.split("/")):
        raise SafeError("LINK_PATH_REJECTED")
    if action == "upload":
        valid = re.fullmatch(r"/seafhttp/upload-api/[A-Za-z0-9_-]{1,256}/?", p.path)
    elif action in ("download", "verify", "restore"):
        valid = re.fullmatch(r"/seafhttp/files/[A-Za-z0-9_-]{1,256}/[^/]+", p.path)
        try:
            leaf = unquote(p.path.rsplit("/", 1)[-1], errors="strict")
        except UnicodeError:
            raise SafeError("LINK_PATH_REJECTED") from None
        if (
            leaf in (".", "..")
            or any(c in leaf for c in "/\\%")
            or any(ord(c) < 32 or ord(c) == 127 for c in leaf)
        ):
            raise SafeError("LINK_PATH_REJECTED")
    else:
        raise SafeError("INVALID_LINK_ACTION")
    if not valid:
        raise SafeError("LINK_PATH_REJECTED")
    return url


@dataclasses.dataclass(frozen=True)
class Response:
    status: int
    headers: dict
    body: bytes


def request(
    origin,
    method,
    target,
    *,
    headers=None,
    body=None,
    max_bytes=MAX_METADATA_BYTES,
    deadline=None,
):
    if (
        method not in ("GET", "POST")
        or not isinstance(target, str)
        or not target.startswith("/")
        or target.startswith("//")
        or "\\" in target
        or any(ord(c) < 32 for c in target)
    ):
        raise SafeError("INVALID_HTTP_REQUEST")
    if type(max_bytes) is not int or not 0 <= max_bytes <= MAX_METADATA_BYTES:
        raise SafeError("INVALID_RESPONSE_LIMIT")
    budget = deadline or Deadline(60)
    budget.remaining()
    conn = PinnedHTTPSConnection(origin, deadline=budget)
    response = None
    try:
        h = {
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if headers:
            h.update(headers)
        conn.request(method, target, body=body, headers=h)
        response = conn.getresponse()
        if sum(len(k) + len(v) for k, v in response.getheaders()) > 65536:
            raise SafeError("HTTP_HEADERS_TOO_LARGE")
        if 300 <= response.status < 400:
            raise SafeError("REDIRECT_REJECTED")
        vals = response.headers.get_all("Content-Length") or []
        if len(vals) > 1 or (
            vals and (not vals[0].isdigit() or int(vals[0]) > max_bytes)
        ):
            raise SafeError("HTTP_RESPONSE_TOO_LARGE")
        if response.getheader("Transfer-Encoding") and vals:
            raise SafeError("AMBIGUOUS_HTTP_FRAMING")
        if (response.getheader("Content-Encoding") or "identity").lower() != "identity":
            raise SafeError("ENCODED_HTTP_RESPONSE_REJECTED")
        data = response.read(max_bytes + 1)
        budget.remaining()
        if len(data) > max_bytes:
            raise SafeError("HTTP_RESPONSE_TOO_LARGE")
        return Response(
            response.status, {k.lower(): v for k, v in response.getheaders()}, data
        )
    except SafeError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError, UnicodeError):
        raise SafeError("HTTP_TRANSPORT_FAILED") from None
    finally:
        if response is not None:
            response.close()
        conn.close()
