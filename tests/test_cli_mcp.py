"""The CLI and the MCP surface: no command returns a real key."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sc import cli, mcp, vault


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SC_HOME", str(tmp_path))
    monkeypatch.setenv("SC_PASSPHRASE", "test passphrase 123")
    yield tmp_path


def test_init_add_list(capsys):
    assert cli.main(["init"]) == 0
    assert cli.main(["add", "openai", "sk-abc-123456"]) == 0
    capsys.readouterr()
    assert cli.main(["list", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["services"] == ["openai"]


def test_generate_refuses_an_unknown_service(capsys):
    cli.main(["init"])
    assert cli.main(["generate", "nope"]) == 1
    assert "no secret named" in capsys.readouterr().err


def test_a_service_name_is_normalised():
    assert cli._service_name("OPENAI_API_KEY") == "openai"
    assert cli._service_name("GITHUB_TOKEN") == "github"
    assert cli._service_name("stripe") == "stripe"


def test_import_env_dry_run_writes_nothing(tmp_path, capsys):
    cli.main(["init"])
    env_file = tmp_path / "a.env"
    env_file.write_text("OPENAI_API_KEY=sk-1234567890\nSHORT=x\n")
    assert cli.main(["import-env", str(env_file), "--dry-run"]) == 0
    assert "would add openai" in capsys.readouterr().out
    assert vault.open_vault("test passphrase 123") == {}


def test_import_env_stores_the_mapped_service(tmp_path):
    cli.main(["init"])
    env_file = tmp_path / "a.env"
    env_file.write_text('OPENAI_API_KEY="sk-1234567890"\n# comment\nGITHUB_TOKEN=ghp_abcdefghij\n')
    assert cli.main(["import-env", str(env_file)]) == 0
    secrets = vault.open_vault("test passphrase 123")
    assert secrets == {"openai": "sk-1234567890", "github": "ghp_abcdefghij"}


def test_mcp_lists_and_generates_without_leaking(capsys):
    cli.main(["init"])
    cli.main(["add", "openai", "sk-real-abcdef"])

    response = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = [tool["name"] for tool in response["result"]["tools"]]
    assert names == ["sc_list", "sc_generate", "sc_revoke"]

    generated = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                            "params": {"name": "sc_generate",
                                       "arguments": {"service": "openai"}}})
    text = generated["result"]["content"][0]["text"]
    assert "sc_FK_" in text
    assert "sk-real-abcdef" not in text, "the MCP surface must never return the real key"
