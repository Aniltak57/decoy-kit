"""Decoy register (CSV) and placement guide (Markdown).

Both files are restricted: they say exactly where every decoy lives. Store
them with the same care as the decoys' detection logic.
"""

from __future__ import annotations

import csv
from pathlib import Path

from .. import tokens
from ..config import Config, Decoy

ALERT_SOURCE = {
    "credential_file": "Beacon (HTTP/DNS tokens) + cloud audit logs for embedded keys",
    "canary_repo": "Beacon (HTTP/DNS tokens) + cloud audit logs for embedded keys",
    "aws_iam_key": "AWS CloudTrail (decoy account)",
    "aws_secret": "AWS CloudTrail GetSecretValue",
    "azure_service_principal": "Entra ID service principal sign-in logs",
    "azure_kv_secret": "Key Vault diagnostic logs (SecretGet)",
    "docx_token": "Beacon (HTTP token)",
    "url_token": "Beacon (HTTP token)",
    "dns_token": "Beacon (DNS)",
    "fake_win_data": "Canary mailbox + beacon (HTTP token) + file-read audit",
    "web_route": "Beacon (proxied route)",
    "api_decoy": "Beacon (proxied route, tarpit)",
    "honeypot_portal": "Beacon (honeypot)",
    "ad_service_account": "DC Security log 4769",
    "ad_admin": "DC Security log 4624/4625/4768/4771/4776",
    "ad_laps_computer": "DC Security log 4662",
}


def token_artifacts(cfg: Config, secret: bytes, d: Decoy) -> list[str]:
    items: list[str] = []
    if d.type == "url_token":
        items.append(tokens.http_url(cfg, secret, d.id, "url", d.get("suffix", "")))
    elif d.type == "dns_token":
        items.append(tokens.dns_name(cfg, secret, d.id, label=d.get("label", "")))
    elif d.type == "docx_token":
        items.append(tokens.http_url(cfg, secret, d.id, "doc", "/logo.png"))
    elif d.type in ("credential_file", "canary_repo"):
        items.append(tokens.http_url(cfg, secret, d.id, "url", "/hooks/backup-status"))
        if cfg.dns.get("enabled"):
            items.append(tokens.dns_name(cfg, secret, d.id, label=d.get("db_label", "db-replica-01")))
    elif d.type == "fake_win_data":
        items.append(tokens.http_url(cfg, secret, d.id, "url", "/account"))
    elif d.type == "web_route":
        items.extend(d.get("paths", []))
    elif d.type == "api_decoy":
        items.append(d.get("path"))
    return items


def write(cfg: Config, secret: bytes, out: Path, artifacts: dict[str, list[str]]) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    reg = out / "decoy-register.csv"
    with reg.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["decoy_id", "type", "layer", "owner", "placement", "alert_source", "artifacts", "tokens", "status"])
        for d in cfg.decoys:
            w.writerow([
                d.id, d.type, d.layer, d.owner, d.placement, ALERT_SOURCE.get(d.type, ""),
                "; ".join(artifacts.get(d.id, [])), "; ".join(token_artifacts(cfg, secret, d)), "planned",
            ])

    guide = out / "PLACEMENT.md"
    lines = [
        "# Decoy placement guide",
        "",
        "**Restricted.** This file lists where every decoy lives. Share it only with the decoy owners and SOC leads.",
        "",
        "Follow the creation process for each decoy: register, build and test its alert, then plant it.",
        "Run `decoyctl test` after planting and record the result in the register.",
        "",
    ]
    for d in cfg.decoys:
        lines += [f"## {d.id} · {d.type}", "", f"- Owner: {d.owner}", f"- Placement: {d.placement}",
                  f"- Alert source: {ALERT_SOURCE.get(d.type, '')}"]
        for a in artifacts.get(d.id, []):
            lines.append(f"- Artifact: `{a}`")
        for t in token_artifacts(cfg, secret, d):
            lines.append(f"- Token / route: `{t}`")
        lines.append("")
    guide.write_text("\n".join(lines))
    return reg, guide
