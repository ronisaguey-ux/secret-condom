"""The vault: encryption at rest, a wrong passphrase, and an atomic write."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sc import vault


def test_round_trip_and_file_permissions(tmp_path):
    path = vault.seal({"openai": "sk-real"}, "correct horse battery", home=tmp_path)
    assert path.exists()
    assert oct(path.stat().st_mode)[-3:] == "600"
    assert vault.open_vault("correct horse battery", home=tmp_path) == {"openai": "sk-real"}


def test_the_plaintext_is_not_on_disk(tmp_path):
    vault.seal({"openai": "sk-very-secret-value"}, "correct horse battery", home=tmp_path)
    blob = (tmp_path / "vault.enc").read_bytes()
    assert b"sk-very-secret-value" not in blob
    assert b"openai" not in blob


def test_wrong_passphrase_is_a_vault_error_not_a_crash(tmp_path):
    vault.seal({"a": "b"}, "correct horse battery", home=tmp_path)
    with pytest.raises(vault.VaultError):
        vault.open_vault("wrong passphrase", home=tmp_path)


def test_tampering_is_detected(tmp_path):
    path = vault.seal({"a": "b"}, "correct horse battery", home=tmp_path)
    blob = bytearray(path.read_bytes())
    blob[-1] ^= 0xFF
    path.write_bytes(bytes(blob))
    with pytest.raises(vault.VaultError):
        vault.open_vault("correct horse battery", home=tmp_path)


def test_a_foreign_file_is_refused(tmp_path):
    (tmp_path / "vault.enc").write_text("not a vault")
    with pytest.raises(vault.VaultError):
        vault.open_vault("anything", home=tmp_path)


def test_resealing_replaces_atomically(tmp_path):
    vault.seal({"a": "1"}, "correct horse battery", home=tmp_path)
    vault.seal({"a": "2", "b": "3"}, "correct horse battery", home=tmp_path)
    assert vault.open_vault("correct horse battery", home=tmp_path) == {"a": "2", "b": "3"}
    assert not list(tmp_path.glob(".vault-*")), "no temp file may survive a write"
