"""Inputs for the platform modules: AD (PowerShell) and Terraform variable files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..config import Config


def ad_decoys(cfg: Config) -> dict[str, Any]:
    out: dict[str, Any] = {"service_accounts": [], "admins": [], "laps_computers": []}
    for d in cfg.of_type("ad_service_account"):
        out["service_accounts"].append({
            "decoy_id": d.id, "sam_account_name": d.get("sam_account_name"), "spn": d.get("spn"),
            "ou": d.get("ou"), "display_name": d.get("display_name", d.get("sam_account_name")),
            "description": d.get("description", "SQL backup service"),
        })
    for d in cfg.of_type("ad_admin"):
        out["admins"].append({
            "decoy_id": d.id, "sam_account_name": d.get("sam_account_name"), "ou": d.get("ou"),
            "display_name": d.get("display_name", d.get("sam_account_name")),
            "group_name": d.get("group_name", ""), "deny_all_logon_hours": bool(d.get("deny_all_logon_hours", True)),
        })
    for d in cfg.of_type("ad_laps_computer"):
        out["laps_computers"].append({
            "decoy_id": d.id, "computer_name": d.get("computer_name"), "ou": d.get("ou"),
            "description": d.get("description", "Backup server"),
        })
    return out


def aws_key_vars(cfg: Config) -> dict[str, Any]:
    return {"honey_users": {d.id: d.get("user_name") for d in cfg.of_type("aws_iam_key")},
            "hook_names": {d.id: d.get("hook_name", "") for d in cfg.of_type("aws_iam_key")}}


def aws_secret_vars(cfg: Config) -> dict[str, Any]:
    return {"honey_secrets": {d.id: d.get("secret_name") for d in cfg.of_type("aws_secret")},
            "hook_names": {d.id: d.get("hook_name", "") for d in cfg.of_type("aws_secret")}}


def azure_identity_vars(cfg: Config) -> dict[str, Any]:
    kv = []
    for d in cfg.of_type("azure_kv_secret"):
        for v in d.get("vaults", []):
            kv.append({"decoy_id": d.id, "secret_name": d.get("secret_name"),
                       "vault_name": v["name"], "resource_group": v["resource_group"]})
    return {"honey_apps": {d.id: d.get("display_name") for d in cfg.of_type("azure_service_principal")},
            "kv_secrets": kv}


def write(cfg: Config, out: Path) -> list[Path]:
    written: list[Path] = []
    out.mkdir(parents=True, exist_ok=True)
    targets = {
        "ad-decoys.json": ad_decoys(cfg),
        "aws-honey-iam-key.auto.tfvars.json": aws_key_vars(cfg),
        "aws-honey-secret.auto.tfvars.json": aws_secret_vars(cfg),
        "azure-honey-identity.auto.tfvars.json": azure_identity_vars(cfg),
    }
    for name, data in targets.items():
        p = out / name
        p.write_text(json.dumps(data, indent=2) + "\n")
        written.append(p)
    return written
