"""Dummy keys: what an agent holds instead of a real secret.

A dummy is a random token prefixed ``sc_FK_``, recorded against a service name in a
0600 file beside the vault. It carries no information about the real key — it is an
opaque handle, and that is the point: a leaked dummy is worthless off this machine.

The store is separate from the vault on purpose. Revoking a dummy must not require
touching the encrypted secrets, and a rotation of the passphrase must not silently
re-arm every dummy an agent still holds.
"""

from __future__ import annotations

import json
import os
import secrets
import tempfile
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional

PREFIX = "sc_FK_"
TOKEN_BYTES = 18


def dummies_path(home: Optional[Path] = None) -> Path:
    from .vault import default_home

    return (home or default_home()) / "dummies.json"


@dataclass
class Dummy:
    key: str
    service: str
    created: float
    note: str = ""

    @property
    def age_seconds(self) -> float:
        return max(0.0, time.time() - self.created)


def _read(home: Optional[Path]) -> Dict[str, Dummy]:
    path = dummies_path(home)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    out: Dict[str, Dummy] = {}
    for key, row in (raw.get("dummies") or {}).items():
        try:
            out[key] = Dummy(key=key, service=row["service"],
                             created=float(row.get("created", 0)),
                             note=row.get("note", ""))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _write(store: Dict[str, Dummy], home: Optional[Path]) -> Path:
    path = dummies_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"dummies": {k: asdict(v) for k, v in store.items()}}
    handle, temp = tempfile.mkstemp(dir=str(path.parent), prefix=".dummies-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as writer:
            json.dump(payload, writer, indent=1, sort_keys=True)
            writer.flush()
            os.fsync(writer.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return path


def mint(service: str, home: Optional[Path] = None, note: str = "") -> Dummy:
    """Create a dummy for one service. Never reuses a token."""
    store = _read(home)
    key = PREFIX + secrets.token_urlsafe(TOKEN_BYTES)
    dummy = Dummy(key=key, service=service, created=time.time(), note=note)
    store[key] = dummy
    _write(store, home)
    return dummy


def lookup(key: str, home: Optional[Path] = None) -> Optional[Dummy]:
    return _read(home).get(key)


def revoke(key: str, home: Optional[Path] = None) -> bool:
    store = _read(home)
    if key not in store:
        return False
    del store[key]
    _write(store, home)
    return True


def revoke_service(service: str, home: Optional[Path] = None) -> int:
    store = _read(home)
    doomed = [k for k, d in store.items() if d.service == service]
    for key in doomed:
        del store[key]
    if doomed:
        _write(store, home)
    return len(doomed)


def listing(home: Optional[Path] = None, service: Optional[str] = None) -> List[Dummy]:
    store = _read(home)
    rows = list(store.values())
    if service:
        rows = [d for d in rows if d.service == service]
    return sorted(rows, key=lambda d: (d.service, d.created))


def is_dummy(value: str) -> bool:
    return bool(value) and value.startswith(PREFIX)


__all__ = [
    "Dummy", "PREFIX", "is_dummy", "listing", "lookup", "mint", "revoke",
    "revoke_service", "dummies_path",
]
