"""The pipe: swap, allowlist, revocation, and an audit line that names no key."""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sc import dummies, proxy


class Upstream(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length)
        Upstream.seen.append({"auth": self.headers.get("authorization"),
                              "path": self.path, "body": body})
        payload = b'{"ok":true}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture()
def upstream():
    Upstream.seen = []
    server = HTTPServer(("127.0.0.1", 0), Upstream)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()


@pytest.fixture()
def pipe(tmp_path, upstream):
    secrets = {"openai": "sk-real-key-value"}
    server = proxy.serve(secrets, port=0, allow=("127.0.0.1",), home=tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server, tmp_path, upstream
    server.shutdown()


def _post(port, path, dummy, body=b"{}"):
    request = urllib.request.Request(
        "http://127.0.0.1:%d/%s" % (port, path), data=body, method="POST",
        headers={"Authorization": "Bearer " + dummy, "content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status, response.read()


def test_a_dummy_is_swapped_for_the_real_key(pipe):
    server, home, upstream_port = pipe
    dummy = dummies.mint("openai", home=home)
    status, _ = _post(server.server_address[1],
                      "http://127.0.0.1:%d/v1/chat" % upstream_port, dummy.key)
    assert status == 200
    assert Upstream.seen[-1]["auth"] == "Bearer sk-real-key-value"
    assert Upstream.seen[-1]["path"] == "/v1/chat"


def test_an_unknown_dummy_is_refused(pipe):
    server, _, upstream_port = pipe
    with pytest.raises(urllib.error.HTTPError) as caught:
        _post(server.server_address[1], "http://127.0.0.1:%d/x" % upstream_port,
              "sc_FK_not-a-real-one")
    assert caught.value.code == 403


def test_a_revoked_dummy_stops_working(pipe):
    server, home, upstream_port = pipe
    dummy = dummies.mint("openai", home=home)
    dummies.revoke(dummy.key, home=home)
    with pytest.raises(urllib.error.HTTPError) as caught:
        _post(server.server_address[1], "http://127.0.0.1:%d/x" % upstream_port, dummy.key)
    assert caught.value.code == 403


def test_a_destination_outside_the_allowlist_is_refused(tmp_path):
    server = proxy.serve({"openai": "sk"}, port=0, allow=("api.openai.com",), home=tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        dummy = dummies.mint("openai", home=tmp_path)
        with pytest.raises(urllib.error.HTTPError) as caught:
            _post(server.server_address[1], "http://127.0.0.1:1/x", dummy.key)
        assert caught.value.code == 403
    finally:
        server.shutdown()


def test_the_audit_line_names_the_service_and_never_the_key(pipe):
    server, home, upstream_port = pipe
    dummy = dummies.mint("openai", home=home)
    _post(server.server_address[1], "http://127.0.0.1:%d/v1/chat" % upstream_port, dummy.key)
    log = (home / "audit.log").read_text()
    assert "sk-real-key-value" not in log
    assert dummy.key not in log, "only a prefix of the dummy may be logged"
    assert '"service": "openai"' in log


def test_the_proxy_refuses_to_bind_beyond_loopback():
    with pytest.raises(ValueError):
        proxy.ensure_loopback("0.0.0.0")
