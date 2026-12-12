from __future__ import annotations

import pytest

from decoykit import tokens
from decoykit.config import ConfigError, load


def test_example_config_is_valid(cfg):
    assert len(cfg.decoys) == 16
    assert {d.layer for d in cfg.decoys} == {"code", "cloud", "identity", "data", "web"}


def test_missing_secret_is_reported(cfg_path, monkeypatch):
    monkeypatch.delenv("DECOYKIT_TOKEN_SECRET")
    cfg = load(cfg_path)
    with pytest.raises(ConfigError, match="DECOYKIT_TOKEN_SECRET"):
        cfg.token_secret()


def test_invalid_config_lists_errors(tmp_path, env):
    p = tmp_path / "bad.toml"
    p.write_text(
        '[organisation]\nname="x"\n[beacon]\npublic_base_url="ftp://x"\nhealth_path="/"\n'
        '[[sinks]]\ntype="jsonl"\npath="x"\n'
        '[[decoys]]\nid="A"\ntype="web_route"\nowner="o"\npaths=["/static/x"]\n'
        '[[decoys]]\nid="A"\ntype="nope"\nowner="o"\n'
    )
    with pytest.raises(ConfigError) as exc:
        load(p)
    msg = str(exc.value)
    assert "public_base_url" in msg and "health_path" in msg
    assert "reserved prefixes" in msg and "duplicate id" in msg and "unknown type" in msg


def test_tokens_are_deterministic_and_unique(cfg):
    secret = cfg.token_secret()
    table = tokens.lookup_table(cfg, secret)
    assert table == tokens.lookup_table(cfg, secret)
    assert all(tokens.TOKEN_RE.match(t) for t in table)
    # every token maps back to the decoy that produced it
    url = tokens.http_url(cfg, secret, "D07", "doc", "/logo.png")
    tok = url.split("/static/")[1].split("/")[0]
    assert table[tok].decoy_id == "D07"
    # a different secret gives different tokens
    assert tokens.derive(b"another-secret-value", "D07", "doc") != tok


def test_dns_name_contains_token_and_zone(cfg):
    secret = cfg.token_secret()
    name = tokens.dns_name(cfg, secret, "D09", label="db-replica-01")
    label, token, *zone = name.split(".")
    assert label == "db-replica-01"
    assert tokens.lookup_table(cfg, secret)[token].decoy_id == "D09"
    assert ".".join(zone) == "t.example.com"
