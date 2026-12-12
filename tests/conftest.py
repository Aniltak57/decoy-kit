from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config" / "decoys.example.toml"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("DECOYKIT_TOKEN_SECRET", "unit-test-secret-0123456789abcdef")
    monkeypatch.setenv("DECOYKIT_TEST_SECRET", "unit-test-marker")
    monkeypatch.setenv("DECOYKIT_HOOK_KEY", "unit-test-hook-key")


@pytest.fixture
def cfg_path(tmp_path: Path, env) -> Path:
    """Example config with a temp events log and a fast tarpit."""
    text = EXAMPLE.read_text()
    text = text.replace('path = "./var/events.jsonl"', f'path = "{(tmp_path / "events.jsonl").as_posix()}"')
    text = text.replace("min_delay_seconds = 5", "min_delay_seconds = 0.01")
    text = text.replace("max_delay_seconds = 10", "max_delay_seconds = 0.02")
    p = tmp_path / "decoys.toml"
    p.write_text(text)
    return p


@pytest.fixture
def cfg(cfg_path):
    from decoykit.config import load

    return load(cfg_path)


@pytest.fixture
def tf_outputs(tmp_path: Path) -> Path:
    d = tmp_path / "tf"
    d.mkdir()
    (d / "aws-honey-iam-key.json").write_text(json.dumps({"honey_keys": {"sensitive": True, "value": {
        "D02": {"user_name": "svc-terraform-legacy", "access_key_id": "AKIAUNITTEST00000001",
                "secret_access_key": "unit/test/secret/key/value/000000000000"}}}}))
    (d / "azure-honey-identity.json").write_text(json.dumps({"honey_apps": {"sensitive": True, "value": {
        "D04": {"display_name": "svc-backup-sync-legacy", "tenant_id": "00000000-0000-0000-0000-00000000000a",
                "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "client_secret": "unit~test~secret"}}}}))
    return d


def events(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


requires_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
