"""``sc`` — the command line for the local vault.

Commands are deliberately small and none of them prints a real key:

``sc init``              create the vault, set the master passphrase
``sc add SERVICE KEY``   store or replace one secret
``sc list``              service names, never values
``sc generate SERVICE``  mint a dummy key an agent can hold
``sc revoke KEY|--service`` invalidate dummies
``sc proxy``             run the loopback pipe
``sc audit``             the request log, newest last
``sc mcp``               stdio MCP server for agents
``sc import-env PATH``   load ``KEY=value`` pairs from an env file, mapping names to services
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import dummies, proxy, vault
from .vault import VaultError

SERVICE_ALIASES = {
    "openai": "openai",
    "openai_api_key": "openai",
    "deepseek": "deepseek",
    "anthropic": "anthropic",
    "gemini": "gemini",
    "google": "gemini",
    "github": "github",
    "gh": "github",
    "stripe": "stripe",
    "paypal": "paypal",
    "telegram": "telegram",
    "bot_token": "telegram",
    "cloudflare": "cloudflare",
    "aws": "aws",
    "huggingface": "huggingface",
    "hf": "huggingface",
    "intigriti": "intigriti",
    "hackerone": "hackerone",
    "bugcrowd": "bugcrowd",
    "vast": "vast",
    "shodan": "shodan",
    "virustotal": "virustotal",
    "gmail": "gmail",
    "smtp": "smtp",
}


def _service_name(raw: str) -> str:
    lowered = raw.strip().lower()
    for suffix in ("_api_key", "_key", "_token", "_secret", "_pat", "_password"):
        if lowered.endswith(suffix):
            lowered = lowered[: -len(suffix)]
    return SERVICE_ALIASES.get(lowered, lowered)


def cmd_init(args: argparse.Namespace) -> int:
    path = vault.vault_path()
    if path.exists() and not args.force:
        print("a vault already exists at %s (use --force to replace it)" % path, file=sys.stderr)
        return 1
    text = args.passphrase or vault.passphrase()
    if len(text) < 8:
        print("refusing a passphrase shorter than 8 characters", file=sys.stderr)
        return 1
    vault.seal({}, text)
    print("created %s" % path)
    print("set SC_PASSPHRASE in your environment, or you will be prompted each time")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    secrets = vault.unlock()
    service = args.service if args.service in vault.unlock() else _service_name(args.service)
    key = args.key
    if key == "-":
        key = sys.stdin.read().strip()
    if not key:
        print("refusing to store an empty secret", file=sys.stderr)
        return 1
    existed = service in secrets
    secrets[service] = key
    vault.seal(secrets, vault.passphrase())
    print("%s %s (%d service(s) in the vault)"
          % ("replaced" if existed else "added", service, len(secrets)))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    secrets = vault.unlock()
    if args.json:
        print(json.dumps({"services": sorted(secrets)}, indent=1))
        return 0
    if not secrets:
        print("the vault is empty")
        return 0
    for name in sorted(secrets):
        active = len(dummies.listing(service=name))
        print("%-14s %s" % (name, "%d active dummy key(s)" % active if active else "no dummies"))
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    secrets = vault.unlock()
    # An exact name wins: the vault stores names like github_pat and deepseek_example,
    # and normalising those would strip the part that tells them apart.
    service = args.service if args.service in secrets else _service_name(args.service)
    if service not in secrets:
        print("no secret named %r in the vault (see `sc list`)" % service, file=sys.stderr)
        return 1
    dummy = dummies.mint(service, note=args.note or "")
    if args.json:
        print(json.dumps({"service": service, "dummy": dummy.key,
                          "proxy": "http://127.0.0.1:%d/%s" % (args.port, "https://")}))
    else:
        print(dummy.key)
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    if args.service:
        count = dummies.revoke_service(_service_name(args.service))
        print("revoked %d dummy key(s) for %s" % (count, _service_name(args.service)))
        return 0
    if not args.key:
        print("give a dummy key or --service NAME", file=sys.stderr)
        return 1
    if dummies.revoke(args.key):
        print("revoked")
        return 0
    print("no such dummy key", file=sys.stderr)
    return 1


def cmd_proxy(args: argparse.Namespace) -> int:
    proxy.ensure_loopback(args.host)
    secrets = vault.unlock()
    allow = tuple(a.strip() for a in (args.allow or os.environ.get("SC_ALLOW_HOSTS", "")).split(",") if a.strip())
    if not allow and not args.allow_any:
        print("no allowlist: pass --allow api.openai.com,api.github.com "
              "(or --allow-any to accept every destination)", file=sys.stderr)
        return 2
    server = proxy.serve(secrets, port=args.port, allow=allow, allow_any=args.allow_any,
                         resolver_path=Path(args.resolver) if args.resolver else None)
    print("secret-condom proxy on http://%s:%d (%d service(s), %s)"
          % (args.host, args.port, len(secrets),
             "any destination" if args.allow_any else "allowlist: " + ", ".join(allow)))
    if args.resolver:
        print("resolver socket: %s" % args.resolver)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        resolver = getattr(server, "resolver", None)
        if resolver is not None:
            resolver.stop()
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    path = vault.default_home() / "audit.log"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        print("no audit log yet at %s" % path)
        return 0
    for line in lines[-args.tail:]:
        print(line)
    return 0


def cmd_import_env(args: argparse.Namespace) -> int:
    """Load KEY=value pairs from an env file. Dry run by default."""
    secrets = vault.unlock() if not args.dry_run else {}
    path = Path(args.path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print("cannot read %s: %s" % (path, exc.strerror), file=sys.stderr)
        return 1

    planned: List[tuple] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.strip().removeprefix("export ").strip()
        value = value.strip().strip('"').strip("'")
        if not value or len(value) < 8:
            continue
        if args.only and not any(marker in name.upper() for marker in args.only):
            continue
        planned.append((_service_name(name), value, name))

    for service, value, original in planned:
        if args.dry_run:
            print("would add %-14s <- %s (%d chars)" % (service, original, len(value)))
            continue
        secrets[service] = value
    if not args.dry_run and planned:
        vault.seal(secrets, vault.passphrase())
        print("imported %d secret(s) from %s" % (len(planned), path))
    elif not planned:
        print("nothing matched in %s" % path)
    return 0


def cmd_passphrase(args: argparse.Namespace) -> int:
    """Store the passphrase so unattended `sc` runs can open the vault."""
    if args.value == "-":
        import sys as _sys
        value = _sys.stdin.read().strip()
    else:
        value = args.value or vault.passphrase(interactive=True, home=None)
    if len(value) < 8:
        print("refusing a passphrase shorter than 8 characters", file=sys.stderr)
        return 1
    path = vault.store_passphrase(value)
    print("stored the passphrase at %s (mode 0600)" % path)
    print("this file is exactly as strong as the vault key; keep it off any sync")
    return 0


def cmd_import_file(args: argparse.Namespace) -> int:
    """Load a one-value file, or the NAME=value lines of a multi-value file."""
    path = Path(args.path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print("cannot read %s: %s" % (path, exc.strerror), file=sys.stderr)
        return 1

    values = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            name, _, value = line.partition("=")
            name = name.strip().removeprefix("export ").strip()
            value = value.strip().strip('"').strip("'")
            if value:
                values.append((name, value))
        else:
            values.append((None, line))

    if not values:
        print("nothing to import in %s" % path)
        return 1

    if args.service:
        if len(values) > 1:
            print("%s holds %d values; give it a map instead of --service" % (path, len(values)),
                  file=sys.stderr)
            return 1
        planned = [(_service_name(args.service), values[0][1], values[0][0] or path.name)]
    else:
        planned = [(_service_name(name or path.stem), value, name or path.name)
                   for name, value in values]

    secrets = {} if args.dry_run else vault.unlock()
    for service, value, original in planned:
        if args.dry_run:
            print("would add %-22s <- %s (%d chars)" % (service, original, len(value)))
            continue
        secrets[service] = value
    if not args.dry_run:
        vault.seal(secrets, vault.passphrase())
        print("imported %d secret(s) from %s" % (len(planned), path))
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from . import mcp as mcp_server

    return mcp_server.serve()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sc", description="Secret Condom — the local agent vault")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create the vault")
    init.add_argument("--force", action="store_true", help="replace an existing vault")
    init.add_argument("--passphrase", help="set the passphrase non-interactively")
    init.set_defaults(func=cmd_init)

    add = sub.add_parser("add", help="store a secret")
    add.add_argument("service")
    add.add_argument("key", nargs="?", default="-", help="the secret, or - to read stdin")
    add.set_defaults(func=cmd_add)

    listing = sub.add_parser("list", help="service names, never values")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=cmd_list)

    generate = sub.add_parser("generate", help="mint a dummy key for a service")
    generate.add_argument("service")
    generate.add_argument("--note", help="why this key exists")
    generate.add_argument("--port", type=int, default=8088)
    generate.add_argument("--json", action="store_true")
    generate.set_defaults(func=cmd_generate)

    revoke = sub.add_parser("revoke", help="invalidate a dummy key")
    revoke.add_argument("key", nargs="?")
    revoke.add_argument("--service", help="revoke every dummy for a service")
    revoke.set_defaults(func=cmd_revoke)

    prox = sub.add_parser("proxy", help="run the loopback pipe")
    prox.add_argument("--host", default="127.0.0.1")
    prox.add_argument("--port", type=int, default=8088)
    prox.add_argument("--allow", help="comma-separated allowlist of destination hosts")
    prox.add_argument("--allow-any", action="store_true", dest="allow_any")
    prox.add_argument("--resolver", help="also serve the Go proxy on this Unix socket")
    prox.set_defaults(func=cmd_proxy)

    audit = sub.add_parser("audit", help="show the request log")
    audit.add_argument("--tail", type=int, default=40)
    audit.set_defaults(func=cmd_audit)

    importer = sub.add_parser("import-env", help="load an env file into the vault")
    importer.add_argument("path")
    importer.add_argument("--dry-run", action="store_true", dest="dry_run")
    importer.add_argument("--only", nargs="*", help="only names containing these markers")
    importer.set_defaults(func=cmd_import_env)

    pass_cmd = sub.add_parser("passphrase", help="store the passphrase in a 0600 file")
    pass_cmd.add_argument("value", nargs="?", default="-", help="the passphrase, or - for stdin")
    pass_cmd.set_defaults(func=cmd_passphrase)

    file_cmd = sub.add_parser("import-file", help="load a .env file, one value or many")
    file_cmd.add_argument("path")
    file_cmd.add_argument("--service", help="treat the file as one value for this service")
    file_cmd.add_argument("--dry-run", action="store_true", dest="dry_run")
    file_cmd.set_defaults(func=cmd_import_file)

    mcp_cmd = sub.add_parser("mcp", help="stdio MCP server")
    mcp_cmd.set_defaults(func=cmd_mcp)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except VaultError as exc:
        print("vault: %s" % exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
