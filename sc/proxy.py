"""The pipe: a loopback HTTP proxy that swaps a dummy key for its real one.

An agent sends ``POST http://127.0.0.1:8088/https://api.openai.com/v1/chat/...`` with
``Authorization: Bearer sc_FK_…``. The proxy resolves the dummy, puts the real key in
the header, forwards the request and returns the response. The agent never sees the
real key, and the dummy is useless anywhere else because only this process on
127.0.0.1 knows what it means.

Decisions worth stating:

* **Allowlist by default.** A proxy that will forward to any host is an open relay
  wearing a security badge. With no allowlist configured, every destination is
  refused and the error says how to add one.
* **The audit log records the service and the destination, never the key** — not the
  real one, and only a prefix of the dummy, enough to correlate a session.
* **Loopback only, checked at bind time.** Binding 0.0.0.0 would expose the swap to
  the LAN, which defeats the whole design.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional, Tuple

from . import dummies
from .vault import default_home

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}


def audit(entry: Dict[str, object], home: Optional[Path] = None) -> None:
    path = (home or default_home()) / "audit.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    row = dict(entry)
    row.setdefault("ts", time.time())
    try:
        with path.open("a", encoding="utf-8") as writer:
            writer.write(json.dumps(row, sort_keys=True) + "\n")
        os.chmod(path, 0o600)
    except OSError:
        pass


class Broker:
    """Holds the unlocked secrets for the lifetime of one proxy process."""

    def __init__(self, secrets: Dict[str, str], allow: Tuple[str, ...] = (),
                 allow_any: bool = False, home: Optional[Path] = None) -> None:
        self.secrets = secrets
        self.allow = tuple(host.lower().strip() for host in allow if host.strip())
        self.allow_any = allow_any
        self.home = home

    def resolve(self, dummy_key: str) -> Optional[str]:
        record = dummies.lookup(dummy_key, self.home)
        if not record:
            return None
        return self.secrets.get(record.service)

    def destination_allowed(self, host: str) -> bool:
        if self.allow_any:
            return True
        host = host.lower()
        return any(host == allowed or host.endswith("." + allowed) for allowed in self.allow)


def _split_target(path: str) -> Optional[urllib.parse.ParseResult]:
    """The path is the destination: /https://host/path or /host/path."""
    raw = path.lstrip("/")
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlsplit(raw)
    if not parsed.hostname:
        return None
    return parsed


class Handler(BaseHTTPRequestHandler):
    server_version = "secret-condom/1.0"
    protocol_version = "HTTP/1.1"

    broker: Broker  # set on the subclass created by serve()

    def log_message(self, fmt: str, *args) -> None:  # quieter than stderr spam
        entry = {"event": "http", "message": fmt % args}
        audit(entry, self.broker.home)

    def _fail(self, code: int, reason: str) -> None:
        body = json.dumps({"error": reason}).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, method: str) -> None:
        target = _split_target(self.path)
        if target is None:
            self._fail(400, "the path must be the destination, e.g. /https://api.openai.com/v1/x")
            return

        header = self.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not dummies.is_dummy(token):
            self._fail(401, "send Authorization: Bearer sc_FK_...")
            return

        record = dummies.lookup(token, self.broker.home)
        real = self.broker.resolve(token)
        if record is None or real is None:
            audit({"event": "deny", "reason": "unknown or revoked dummy",
                   "dummy": token[:12], "host": target.hostname}, self.broker.home)
            self._fail(403, "that dummy key is unknown or revoked")
            return

        if not self.broker.destination_allowed(target.hostname or ""):
            audit({"event": "deny", "reason": "destination not allowed",
                   "service": record.service, "host": target.hostname}, self.broker.home)
            self._fail(403, "destination %s is not on the allowlist" % target.hostname)
            return

        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else None

        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
        headers["Authorization"] = "Bearer " + real
        # The client addressed the proxy, so its Host header names 127.0.0.1:8088.
        # Forwarding that untouched makes the destination serve the wrong vhost: a
        # CloudFront-fronted API answers 401/403 before it ever looks at the key.
        # Host must name the destination.
        host_header = target.hostname or ""
        if target.port and target.port not in (80, 443):
            host_header = f"{host_header}:{target.port}"
        headers["Host"] = host_header

        port = target.port or (443 if target.scheme == "https" else 80)
        if target.scheme == "https":
            connection = http.client.HTTPSConnection(
                target.hostname, port, timeout=60, context=ssl.create_default_context())
        else:
            connection = http.client.HTTPConnection(target.hostname, port, timeout=60)

        upstream_path = urllib.parse.urlunsplit(("", "", target.path or "/", target.query, ""))
        started = time.time()
        try:
            connection.request(method, upstream_path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read()
        except (OSError, http.client.HTTPException) as exc:
            audit({"event": "error", "service": record.service, "host": target.hostname,
                   "error": exc.__class__.__name__}, self.broker.home)
            self._fail(502, "upstream request failed: %s" % exc.__class__.__name__)
            return
        finally:
            connection.close()

        audit({"event": "forward", "service": record.service, "host": target.hostname,
               "method": method, "status": response.status,
               "ms": int((time.time() - started) * 1000),
               "bytes": len(payload), "dummy": token[:12]}, self.broker.home)

        self.send_response(response.status)
        for key, value in response.getheaders():
            if key.lower() in HOP_BY_HOP:
                continue
            self.send_header(key, value)
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")


class Resolver:
    """A Unix socket that answers dummy -> real for the Go proxy.

    The Go binary cannot derive an Argon2id key with the standard library, and
    handing it the passphrase would put the vault in two processes. So it asks this
    broker over a 0600 socket, one lookup per request, and holds nothing at rest.
    """

    def __init__(self, broker: Broker, path: Path) -> None:
        self.broker = broker
        self.path = path
        self._socket: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.path.exists():
            self.path.unlink()
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.bind(str(self.path))
        os.chmod(self.path, 0o600)
        self._socket.listen(16)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        assert self._socket is not None
        while True:
            try:
                connection, _ = self._socket.accept()
            except OSError:
                return
            with connection:
                try:
                    request = connection.makefile("rwb")
                    line = request.readline(4096).decode("utf-8", "replace").strip()
                    real = self.broker.resolve(line) if line else None
                    if real is None:
                        request.write(b"ERR unknown\n")
                    else:
                        request.write(("OK " + real + "\n").encode("utf-8"))
                    request.flush()
                except OSError:
                    continue

    def stop(self) -> None:
        if self._socket is not None:
            self._socket.close()
        if self.path.exists():
            try:
                self.path.unlink()
            except OSError:
                pass


def serve(secrets: Dict[str, str], port: int = 8088, allow: Tuple[str, ...] = (),
          allow_any: bool = False, home: Optional[Path] = None,
          resolver_path: Optional[Path] = None) -> ThreadingHTTPServer:
    """Start the proxy. Caller owns shutdown (serve_forever in tests is a thread)."""
    broker = Broker(secrets, allow=allow, allow_any=allow_any, home=home)
    handler = type("BoundHandler", (Handler,), {"broker": broker})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True

    if resolver_path is not None:
        resolver = Resolver(broker, Path(resolver_path))
        resolver.start()
        server.resolver = resolver  # type: ignore[attr-defined]
    return server


def ensure_loopback(host: str) -> None:
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("the proxy only binds loopback; %r would expose it" % host)


__all__ = ["Broker", "Handler", "Resolver", "audit", "ensure_loopback", "serve"]
