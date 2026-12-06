"""A stdio MCP server so an agent asks for a handle instead of holding a secret.

Tools are intentionally three, and none of them returns a real key:

* ``sc_list``      services available in the vault
* ``sc_generate``  mint a dummy key for one service, plus the proxy URL to use
* ``sc_revoke``    invalidate a dummy key

An agent that only has these tools cannot exfiltrate a secret, because the protocol
has no verb that returns one. That is the same property as the CLI, enforced one
layer up.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional

from . import dummies, vault
from .cli import _service_name

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "sc_list",
        "description": "List the service names available in the local secret vault.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sc_generate",
        "description": (
            "Mint a dummy key (sc_FK_...) for one service. Send it to the local proxy "
            "as a Bearer token; the proxy swaps it for the real key. The real key is "
            "never returned by this tool."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Service name, e.g. openai"},
                "note": {"type": "string", "description": "Why this handle exists"},
            },
            "required": ["service"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sc_revoke",
        "description": "Invalidate a dummy key you were given.",
        "inputSchema": {
            "type": "object",
            "properties": {"key": {"type": "string"}},
            "required": ["key"],
            "additionalProperties": False,
        },
    },
]


def _call(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "sc_list":
        secrets = vault.unlock(interactive=False)
        return {"services": sorted(secrets)}

    if name == "sc_generate":
        service = _service_name(str(arguments.get("service", "")))
        secrets = vault.unlock(interactive=False)
        if service not in secrets:
            return {"error": "no such service: %s" % service,
                    "services": sorted(secrets)}
        dummy = dummies.mint(service, note=str(arguments.get("note", "")))
        return {
            "service": service,
            "dummy": dummy.key,
            "proxy": "http://127.0.0.1:8088/",
            "usage": ("POST http://127.0.0.1:8088/https://api.example.com/path with "
                      "Authorization: Bearer " + dummy.key),
        }

    if name == "sc_revoke":
        key = str(arguments.get("key", ""))
        return {"revoked": dummies.revoke(key)}

    return {"error": "unknown tool: %s" % name}


def handle(request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = request.get("method")
    request_id = request.get("id")

    def reply(result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    if method == "initialize":
        return reply({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "secret-condom", "version": "1.0.0"},
        })
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "tools/list":
        return reply({"tools": TOOLS})
    if method == "tools/call":
        params = request.get("params") or {}
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            payload = _call(name, arguments)
        except vault.VaultError as exc:
            payload = {"error": str(exc)}
        text = json.dumps(payload, indent=1)
        return reply({"content": [{"type": "text", "text": text}],
                      "isError": "error" in payload})
    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": -32601, "message": "unknown method: %s" % method}}


def serve() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            print(json.dumps({"jsonrpc": "2.0", "id": None,
                              "error": {"code": -32700, "message": "parse error"}}), flush=True)
            continue
        response = handle(request)
        if response is not None:
            print(json.dumps(response), flush=True)
    return 0


__all__ = ["TOOLS", "handle", "serve"]
