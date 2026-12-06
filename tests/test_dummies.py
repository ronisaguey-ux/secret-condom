"""Dummy keys: unique, resolvable, revocable, and never holding the secret."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sc import dummies


def test_a_dummy_is_prefixed_and_unique(tmp_path):
    first = dummies.mint("openai", home=tmp_path)
    second = dummies.mint("openai", home=tmp_path)
    assert first.key.startswith(dummies.PREFIX)
    assert first.key != second.key


def test_lookup_finds_the_service(tmp_path):
    dummy = dummies.mint("github", home=tmp_path)
    assert dummies.lookup(dummy.key, home=tmp_path).service == "github"


def test_revoke_removes_it(tmp_path):
    dummy = dummies.mint("github", home=tmp_path)
    assert dummies.revoke(dummy.key, home=tmp_path) is True
    assert dummies.lookup(dummy.key, home=tmp_path) is None


def test_revoke_by_service(tmp_path):
    dummies.mint("github", home=tmp_path)
    dummies.mint("github", home=tmp_path)
    dummies.mint("openai", home=tmp_path)
    assert dummies.revoke_service("github", home=tmp_path) == 2
    assert len(dummies.listing(home=tmp_path, service="openai")) == 1


def test_the_store_is_0600_and_holds_no_secret(tmp_path):
    dummies.mint("openai", home=tmp_path)
    path = dummies.dummies_path(tmp_path)
    assert oct(path.stat().st_mode)[-3:] == "600"
    assert "sk-" not in path.read_text()
