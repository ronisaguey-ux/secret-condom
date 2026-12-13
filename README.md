# Secret Condom — the local agent vault

The agent never touches the real key. It holds a **dummy** (`sc_FK_…`), sends it to a
loopback proxy, and the proxy swaps it for the real key on the way out. A leaked
dummy is worthless anywhere except this machine.

Two parts, no browser extension, no third language:

| Part | What it is |
| --- | --- |
| `sc` | Python CLI + vault + proxy + MCP server |
| `sc-proxy` | the same pipe in Go, for a single binary |

## Install

```bash
pip install -e .          # gives you `sc`
cd proxy && go build -o sc-proxy .   # optional: the Go proxy
```

## Use

```bash
sc init                                   # create ~/.secret-condom/vault.enc
sc passphrase -                           # optional: store it 0600 for unattended runs
sc add openai sk-proj-…                   # or: … | sc add openai -
sc list                                   # service names only, never values
sc generate openai                        # -> sc_FK_J7KnXGqKJJ_v-ZTumjdUf1iG
sc proxy --allow api.openai.com,api.github.com
```

The agent then sends:

```bash
curl http://127.0.0.1:8088/https://api.openai.com/v1/chat/completions \
  -H "Authorization: Bearer sc_FK_J7KnXGqKJJ_v-ZTumjdUf1iG" \
  -d '{"model":"gpt-4o-mini","messages":[…]}}'
```

and the upstream receives `Authorization: Bearer sk-proj-…`.

Revoke a handle when a task ends: `sc revoke sc_FK_…` or `sc revoke --service openai`.

## Vault format

`~/.secret-condom/vault.enc`, mode `0600`, directory `0700`:

```
"SCOV" | version(1) | salt(16) | nonce(12) | AES-256-GCM(ciphertext)
```

The key is `Argon2id(passphrase, salt)` — 64 MiB, 3 passes, 2 lanes, 32-byte output.
The header is authenticated as associated data, so a flipped version byte fails the
same way a flipped ciphertext does. Writes are temp-file + fsync + rename, so a
crash cannot leave a half vault.

**Where the passphrase comes from:** `SC_PASSPHRASE`, then `~/.secret-condom/passphrase`
(mode `0600`), then a prompt. The file is the convenience mode and it is *exactly as
strong as the vault key* — anyone who reads it can open the vault. It exists because
an unattended agent cannot answer a prompt, and because this machine has no
`libsecret` CLI. The moment one is installed, keyring support belongs here; until
then the README will not pretend otherwise.

## The proxy

* Binds `127.0.0.1` only, and refuses any other host at startup.
* **Allowlist is mandatory.** With no `--allow`, the proxy exits rather than becoming
  an open relay. `--allow-any` exists for tests and logs a warning-shaped line in the
  audit trail.
* Dummy → real happens per request, never cached, so `sc revoke` takes effect on the
  next call rather than on the next restart.
* Every request appends one JSON line to `~/.secret-condom/audit.log`: timestamp,
  service, destination host, method, status, duration, bytes, and the **first 12
  characters** of the dummy. The real key never appears, and neither does a usable
  fragment of a dummy.

The Go binary holds nothing at rest: it asks the Python broker over a `0600` Unix
socket (`sc proxy --resolver ~/.secret-condom/resolver.sock`), one lookup per request.

## MCP

`sc mcp` speaks JSON-RPC on stdio and exposes exactly three tools — `sc_list`,
`sc_generate`, `sc_revoke`. There is deliberately **no tool that returns a real key**,
so an agent wired to this server cannot exfiltrate one even if it tries.

```json
{"mcpServers": {"secret-condom": {"command": "sc", "args": ["mcp"]}}}
```

## Bulk import (optional)

`scripts/load_owner_env.py` seals a directory of credential files into the vault in one
pass. It reads a JSON map from `--map` (default `scripts/owner_env_map.json`);
`scripts/owner_env_map.example.json` shows the format. Dry run is the default; `--apply`
writes.

| variable | default | meaning |
| --- | --- | --- |
| `SC_OWNER_ENV_MAP` | `scripts/owner_env_map.json` | map of credential files to vault services (override with `--map`) |
| `SC_HOME_DIR` | `$HOME` | root the map's `home` entries are resolved against |
| `SC_WORKSPACE_DIR` | `$HOME/Roni_workspace` | root the map's `workspace` entries are resolved against |

## Tests

```bash
python3 -m pytest tests -q      # 23 tests: vault, dummies, proxy, cli, mcp
```

The proxy tests run against a real local upstream, not a mock: the assertion that
matters is that the upstream *received the real key while the caller never saw it*.

## What this is not

* Not a keyring replacement. It is a vault plus a pipe for this machine.
* Not a secret scanner. That is `shengcun`.
* Not related to `commit-condom`, which is a specialist gate for git pushes.

## Our stack

Built inside our own agent stack and recommended alongside it:

- [commit-condom](https://github.com/ronisaguey-ux/commit-condom) — the pre-push gate these commits go through: file and line caps, conventional subjects, secret scan.
- [tool-call-compactor](https://github.com/ronisaguey-ux/tool-call-compactor) — one MCP entry point for the agent: grouped tools, budgeted results, a single config line.

This project still runs standalone, but outside that stack you re-wire delivery, model fallback
and the commit gate yourself.
