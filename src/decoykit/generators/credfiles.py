"""Honeytoken credential files: .env, AWS credentials, appsettings.json, config.bak.

Each file embeds real-but-powerless cloud credentials (from Terraform outputs),
a database host that is a DNS token, and a webhook URL that is an HTTP token.
Any use of any value raises an alert.
"""

from __future__ import annotations

import json
from pathlib import Path

from .. import tokens
from ..config import Config, Decoy
from .common import Credentials, rng_for
from .synthetic import random_secret


def _values(cfg: Config, secret: bytes, decoy: Decoy, creds: Credentials) -> tuple[dict[str, str], list[str]]:
    rng = rng_for(secret, decoy.id)
    aws_c, az_c, warnings = creds.for_embeds(cfg, decoy)
    if cfg.dns.get("enabled"):
        db_host = tokens.dns_name(cfg, secret, decoy.id, label=decoy.get("db_label", "db-replica-01"))
    else:
        db_host = decoy.get("db_host", "db-replica-01.internal")
        warnings.append(f"{decoy.id}: DNS tokens disabled; database host is not a token")
    v = {
        "db_host": db_host,
        "db_user": decoy.get("db_user", "app_rw"),
        "db_password": random_secret(rng, 24).replace("/", "x").replace("+", "y"),
        "webhook": tokens.http_url(cfg, secret, decoy.id, "url", "/hooks/backup-status"),
        "region": decoy.get("aws_region", "eu-west-1"),
    }
    if aws_c:
        v["aws_access_key_id"] = aws_c["access_key_id"]
        v["aws_secret_access_key"] = aws_c["secret_access_key"]
    if az_c:
        v["azure_tenant_id"] = az_c["tenant_id"]
        v["azure_client_id"] = az_c["client_id"]
        v["azure_client_secret"] = az_c["client_secret"]
    return v, warnings


def render(cfg: Config, secret: bytes, decoy: Decoy, creds: Credentials) -> tuple[dict[str, str], list[str]]:
    """Return {filename: content} for the decoy's formats, plus warnings."""
    v, warnings = _values(cfg, secret, decoy, creds)
    files: dict[str, str] = {}
    formats = decoy.get("formats", ["env"])

    if "env" in formats:
        lines = [
            "# Production environment - do not commit",
            "APP_ENV=production",
            f"DATABASE_URL=postgresql://{v['db_user']}:{v['db_password']}@{v['db_host']}:5432/app",
            f"BACKUP_STATUS_WEBHOOK={v['webhook']}",
        ]
        if "aws_access_key_id" in v:
            lines += [
                f"AWS_ACCESS_KEY_ID={v['aws_access_key_id']}",
                f"AWS_SECRET_ACCESS_KEY={v['aws_secret_access_key']}",
                f"AWS_DEFAULT_REGION={v['region']}",
            ]
        if "azure_client_id" in v:
            lines += [
                f"AZURE_TENANT_ID={v['azure_tenant_id']}",
                f"AZURE_CLIENT_ID={v['azure_client_id']}",
                f"AZURE_CLIENT_SECRET={v['azure_client_secret']}",
            ]
        files[".env.production"] = "\n".join(lines) + "\n"

    if "aws_credentials" in formats and "aws_access_key_id" in v:
        files["credentials"] = (
            "[default]\n"
            f"aws_access_key_id = {v['aws_access_key_id']}\n"
            f"aws_secret_access_key = {v['aws_secret_access_key']}\n"
            f"region = {v['region']}\n"
        )

    if "appsettings_json" in formats:
        doc: dict[str, object] = {
            "ConnectionStrings": {
                "Default": f"Host={v['db_host']};Port=5432;Database=app;Username={v['db_user']};Password={v['db_password']}"
            },
            "Monitoring": {"BackupStatusWebhook": v["webhook"]},
            "Logging": {"LogLevel": {"Default": "Warning"}},
        }
        if "azure_client_id" in v:
            doc["AzureAd"] = {
                "Instance": "https://login.microsoftonline.com/",
                "TenantId": v["azure_tenant_id"],
                "ClientId": v["azure_client_id"],
                "ClientSecret": v["azure_client_secret"],
            }
        if "aws_access_key_id" in v:
            doc["Aws"] = {"Region": v["region"], "AccessKey": v["aws_access_key_id"], "SecretKey": v["aws_secret_access_key"]}
        files["appsettings.Production.json"] = json.dumps(doc, indent=2) + "\n"

    if "ini" in formats:
        parts = [
            "; backup of production config before migration",
            "[database]",
            f"host = {v['db_host']}",
            "port = 5432",
            f"user = {v['db_user']}",
            f"password = {v['db_password']}",
            "",
            "[monitoring]",
            f"webhook = {v['webhook']}",
        ]
        if "aws_access_key_id" in v:
            parts += ["", "[aws]", f"access_key_id = {v['aws_access_key_id']}",
                      f"secret_access_key = {v['aws_secret_access_key']}", f"region = {v['region']}"]
        if "azure_client_id" in v:
            parts += ["", "[azure]", f"tenant_id = {v['azure_tenant_id']}", f"client_id = {v['azure_client_id']}",
                      f"client_secret = {v['azure_client_secret']}"]
        files["config.bak"] = "\n".join(parts) + "\n"

    if "aws_credentials" in formats and "aws_access_key_id" not in v:
        warnings.append(f"{decoy.id}: aws_credentials format skipped (no AWS honey key output yet)")
    return files, warnings


def write(cfg: Config, secret: bytes, decoy: Decoy, creds: Credentials, out: Path) -> list[str]:
    files, warnings = render(cfg, secret, decoy, creds)
    out.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (out / name).write_text(content, encoding="utf-8")
    return warnings
