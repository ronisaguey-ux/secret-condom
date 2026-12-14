#!/usr/bin/env python3
"""Load the owner's credential files into the central vault.

Reads ``scripts/owner_env_map.json`` — one entry per file, either a single value
(``service``) or a set of ``NAME=value`` lines (``names``) — and writes them into
``~/.secret-condom/vault.enc`` in one seal.

Nothing is printed but service names, source file names and value lengths. Dry run is
the default; ``--apply`` writes.

Files that hold identity documents, card numbers or wallet passwords are not in the
map on purpose. The vault is for service credentials a program can use, not for
things that must stay in a human's head.
"""

from __future__ import annotations

import argparse
import json
import re
import os
import sys
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sc import vault  # noqa: E402

# Operator layout, overridable: nothing here assumes one machine's paths.
BASES = {
    "home": Path(os.environ.get("SC_HOME_DIR", Path.home())),
    "workspace": Path(os.environ.get("SC_WORKSPACE_DIR", Path.home() / "Roni_workspace")),
}


def read_values(path: Path) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        candidate = line.split("=", 1)[0].strip().removeprefix("export ").strip()
        if "=" in line and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", candidate):
            name, _, value = line.partition("=")
            name = candidate
        else:
            name, value = "", line
        value = value.strip().strip('"').strip("'")
        if value:
            pairs.append((name, value))
    return pairs


def _slug(text: str) -> str:
    """A filesystem-safe, still-readable tag for a losing value's source."""
    keep = [c if (c.isalnum() or c in "-_") else "-" for c in text]
    return "".join(keep).strip("-")[:40] or "dup"


def plan(entry_map: Dict[str, Dict[str, object]]) -> List[Tuple[str, str, Path, str]]:
    planned: List[Tuple[str, str, Path, str]] = []
    for group, entries in entry_map.items():
        if group.startswith("_"):
            continue
        base = BASES[group]
        for relative, spec in entries.items():
            path = base / relative
            if not path.exists():
                print("missing %s (skipped)" % path, file=sys.stderr)
                continue
            pairs = read_values(path)
            if "service" in spec:
                if spec.get("join") and pairs:
                    planned.append((str(spec["service"]),
                                    "\n".join(value for _, value in pairs), path, relative))
                    continue
                if len(pairs) != 1:
                    print("%s holds %d values but the map says one (skipped)" % (path, len(pairs)),
                          file=sys.stderr)
                    continue
                planned.append((str(spec["service"]), pairs[0][1], path, relative))
                continue
            wanted: Dict[str, str] = {str(k): str(v) for k, v in (spec.get("names") or {}).items()}
            for name, value in pairs:
                if name in wanted:
                    planned.append((wanted[name], value, path, "%s:%s" % (relative, name)))
    return planned


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--map",
        default=os.environ.get("SC_OWNER_ENV_MAP", str(ROOT / "scripts" / "owner_env_map.json")),
        help="path to a map of credential files to vault services",
    )
    parser.add_argument("--apply", action="store_true", help="write the vault (default is a dry run)")
    args = parser.parse_args(argv)

    entry_map = json.loads(Path(args.map).read_text())
    planned = plan(entry_map)

    merged: Dict[str, str] = {} if args.apply else {}
    conflicts = 0
    for service, value, path, source in planned:
        if service in merged and merged[service] != value:
            # NEVER last-wins. On 2026-12-10 three files (h1.env, hackerone.env,
            # hackerone_api.env) all mapped to service "hackerone_api"; the dead token was
            # written last and the working one was lost. The first value keeps the name and
            # every loser is preserved under "<service>__<source>" so nothing disappears.
            conflicts += 1
            loser = "%s__%s" % (service, _slug(source))
            print("conflict: %s differs between %s and an earlier file; keeping the earlier "
                  "value under its name and storing this one as %s" % (service, source, loser),
                  file=sys.stderr)
            merged[loser] = value
            continue
        merged[service] = value

    if not args.apply:
        for service in sorted(merged):
            source = next((src for name, _, _, src in planned if name == service), "<conflict copy>")
            print("would add %-26s <- %-40s (%d chars)" % (service, source, len(merged[service])))
        print("%d service(s) planned, %d conflict(s); re-run with --apply" % (len(merged), conflicts))
        return 0

    secrets = vault.unlock()
    duplicated = 0
    for service, value in merged.items():
        if service in secrets and secrets[service] != value:
            duplicated += 1
        secrets[service] = value
    vault.seal(secrets, vault.passphrase())
    print("vault now holds %d service(s); %d replaced, %d conflict(s) resolved"
          % (len(secrets), duplicated, conflicts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
