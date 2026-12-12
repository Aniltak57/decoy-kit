"""Generate every decoy artifact from the configuration."""

from __future__ import annotations

from pathlib import Path

from ..config import Config
from . import credfiles, data, docx, infra, register, repo, webassets
from .common import Credentials


def generate_all(cfg: Config, secret: bytes, out: Path, tf_outputs: Path | None = None,
                 beacon_upstream: str = "http://127.0.0.1:8080") -> tuple[dict[str, list[str]], list[str]]:
    """Write all artifacts under `out`. Returns ({decoy_id: [paths]}, warnings)."""
    creds = Credentials.load(tf_outputs)
    artifacts: dict[str, list[str]] = {}
    warnings: list[str] = []
    decoys_dir = out / "decoys"

    for d in cfg.decoys:
        target = decoys_dir / d.id
        paths: list[str] = []
        if d.type == "credential_file":
            warnings += credfiles.write(cfg, secret, d, creds, target)
            paths = [str(p) for p in sorted(target.iterdir())]
        elif d.type == "canary_repo":
            repo_path, w = repo.write(cfg, secret, d, creds, target)
            warnings += w
            paths = [str(repo_path)]
        elif d.type == "docx_token":
            paths = [str(docx.write(cfg, secret, d, target))]
        elif d.type == "fake_win_data":
            csv_path, emails = data.write(cfg, secret, d, target)
            (target / "canary-emails.txt").write_text("\n".join(emails) + "\n")
            paths = [str(csv_path), str(target / "canary-emails.txt")]
        if paths:
            artifacts[d.id] = paths

    web_paths = webassets.write(cfg, out / "web", beacon_upstream)
    for d in cfg.of_type("web_route", "api_decoy", "honeypot_portal"):
        artifacts.setdefault(d.id, []).extend(str(p) for p in web_paths)

    infra_paths = infra.write(cfg, out / "infra")
    for d in cfg.of_type("ad_service_account", "ad_admin", "ad_laps_computer"):
        artifacts.setdefault(d.id, []).append(str(out / "infra" / "ad-decoys.json"))
    for d in cfg.of_type("aws_iam_key"):
        artifacts.setdefault(d.id, []).append(str(out / "infra" / "aws-honey-iam-key.auto.tfvars.json"))
    for d in cfg.of_type("aws_secret"):
        artifacts.setdefault(d.id, []).append(str(out / "infra" / "aws-honey-secret.auto.tfvars.json"))
    for d in cfg.of_type("azure_service_principal", "azure_kv_secret"):
        artifacts.setdefault(d.id, []).append(str(out / "infra" / "azure-honey-identity.auto.tfvars.json"))
    del infra_paths

    register.write(cfg, secret, out, artifacts)
    return artifacts, warnings
