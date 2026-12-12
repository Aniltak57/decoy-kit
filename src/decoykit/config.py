"""Load and validate decoy-kit configuration (TOML)."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """Raised when the configuration is invalid."""


# Fields each decoy type must define (beyond id/type/owner/placement).
DECOY_TYPES: dict[str, dict[str, Any]] = {
    "credential_file": {"required": ["formats"], "layer": "code"},
    "canary_repo": {"required": ["repo_name"], "layer": "code"},
    "aws_iam_key": {"required": ["user_name"], "layer": "cloud"},
    "aws_secret": {"required": ["secret_name"], "layer": "cloud"},
    "azure_service_principal": {"required": ["display_name"], "layer": "identity"},
    "azure_kv_secret": {"required": ["secret_name", "vaults"], "layer": "cloud"},
    "docx_token": {"required": ["filename"], "layer": "data"},
    "url_token": {"required": ["label"], "layer": "data"},
    "dns_token": {"required": ["label"], "layer": "data"},
    "fake_win_data": {"required": ["filename", "canary_domain"], "layer": "data"},
    "web_route": {"required": ["paths"], "layer": "web"},
    "api_decoy": {"required": ["path"], "layer": "web"},
    "honeypot_portal": {"required": [], "layer": "web"},
    "ad_service_account": {"required": ["sam_account_name", "spn", "ou"], "layer": "identity"},
    "ad_admin": {"required": ["sam_account_name", "ou"], "layer": "identity"},
    "ad_laps_computer": {"required": ["computer_name", "ou"], "layer": "identity"},
}

CREDENTIAL_FORMATS = {"env", "aws_credentials", "appsettings_json", "ini"}
SINK_TYPES = {"jsonl", "syslog", "splunk_hec", "webhook"}
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


@dataclass
class Decoy:
    id: str
    type: str
    owner: str
    placement: str
    raw: dict[str, Any]

    @property
    def layer(self) -> str:
        return DECOY_TYPES[self.type]["layer"]

    def get(self, key: str, default: Any = None) -> Any:
        return self.raw.get(key, default)


@dataclass
class Config:
    path: Path
    organisation: dict[str, Any]
    beacon: dict[str, Any]
    alerting: dict[str, Any]
    sinks: list[dict[str, Any]]
    decoys: list[Decoy] = field(default_factory=list)

    # -- convenience -----------------------------------------------------
    def decoy(self, decoy_id: str) -> Decoy:
        for d in self.decoys:
            if d.id == decoy_id:
                return d
        raise KeyError(decoy_id)

    def of_type(self, *types: str) -> list[Decoy]:
        return [d for d in self.decoys if d.type in types]

    @property
    def public_base_url(self) -> str:
        return str(self.beacon.get("public_base_url", "")).rstrip("/")

    @property
    def dns(self) -> dict[str, Any]:
        return self.beacon.get("dns", {}) or {}

    @property
    def tarpit(self) -> dict[str, Any]:
        defaults = {
            "min_delay_seconds": 5,
            "max_delay_seconds": 10,
            "max_concurrent_per_ip": 4,
            "max_concurrent_total": 64,
        }
        defaults.update(self.beacon.get("tarpit", {}) or {})
        return defaults

    def token_secret(self) -> bytes:
        env_name = self.organisation.get("token_secret_env", "DECOYKIT_TOKEN_SECRET")
        value = os.environ.get(env_name, "")
        if not value:
            raise ConfigError(
                f"Environment variable {env_name} is not set. It holds the token secret; "
                "generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
            )
        if len(value) < 16:
            raise ConfigError(f"{env_name} is too short; use at least 16 characters.")
        return value.encode()

    def env_value(self, section: dict[str, Any], key: str) -> str | None:
        env_name = section.get(key)
        if not env_name:
            return None
        return os.environ.get(env_name) or None


def load(path: str | os.PathLike[str]) -> Config:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"Config file not found: {p}")
    with p.open("rb") as fh:
        try:
            data = tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{p}: invalid TOML: {exc}") from exc

    cfg = Config(
        path=p,
        organisation=data.get("organisation", {}) or {},
        beacon=data.get("beacon", {}) or {},
        alerting=data.get("alerting", {}) or {},
        sinks=[s for s in data.get("sinks", []) if s.get("enabled", True)],
        decoys=[],
    )
    for raw in data.get("decoys", []):
        cfg.decoys.append(
            Decoy(
                id=str(raw.get("id", "")),
                type=str(raw.get("type", "")),
                owner=str(raw.get("owner", "")),
                placement=str(raw.get("placement", "")),
                raw=raw,
            )
        )
    errors = validate(cfg)
    if errors:
        raise ConfigError("Invalid configuration:\n  - " + "\n  - ".join(errors))
    return cfg


def validate(cfg: Config) -> list[str]:
    errors: list[str] = []
    base = cfg.public_base_url
    if not base.startswith(("http://", "https://")):
        errors.append("beacon.public_base_url must start with http:// or https://")
    hp = str(cfg.beacon.get("health_path", ""))
    if not hp.startswith("/") or len(hp) < 4:
        errors.append("beacon.health_path must start with '/' and be hard to guess")

    for s in cfg.sinks:
        if s.get("type") not in SINK_TYPES:
            errors.append(f"sink type {s.get('type')!r} is not one of {sorted(SINK_TYPES)}")
    if not cfg.sinks:
        errors.append("at least one enabled sink is required (a jsonl sink is recommended)")

    seen_ids: set[str] = set()
    seen_paths: dict[str, str] = {}
    for d in cfg.decoys:
        where = f"decoy {d.id or '<missing id>'}"
        if not _ID_RE.match(d.id):
            errors.append(f"{where}: id must be 1-32 letters, digits, '-' or '_'")
        if d.id in seen_ids:
            errors.append(f"{where}: duplicate id")
        seen_ids.add(d.id)
        spec = DECOY_TYPES.get(d.type)
        if spec is None:
            errors.append(f"{where}: unknown type {d.type!r}")
            continue
        if not d.owner:
            errors.append(f"{where}: owner is required")
        for key in spec["required"]:
            if d.get(key) in (None, "", []):
                errors.append(f"{where}: {key} is required for type {d.type}")
        if d.type == "credential_file":
            bad = set(d.get("formats", [])) - CREDENTIAL_FORMATS
            if bad:
                errors.append(f"{where}: unknown formats {sorted(bad)}")
        for key in ("paths",):
            for path in d.get(key, []) or []:
                errors.extend(_check_path(where, path, seen_paths, d.id))
        if d.type == "api_decoy":
            errors.extend(_check_path(where, d.get("path", ""), seen_paths, d.id))
        if d.type == "dns_token" and not cfg.dns.get("enabled"):
            errors.append(f"{where}: dns_token needs beacon.dns.enabled = true")

    # embeds must reference existing decoys
    for d in cfg.decoys:
        for ref in d.get("embeds", []) or []:
            if ref not in seen_ids:
                errors.append(f"decoy {d.id}: embeds unknown decoy {ref!r}")
    if len(cfg.of_type("honeypot_portal")) > 1:
        errors.append("only one honeypot_portal decoy is supported per beacon")
    return errors


def _check_path(where: str, path: str, seen: dict[str, str], decoy_id: str) -> list[str]:
    errs = []
    if not isinstance(path, str) or not path.startswith("/"):
        errs.append(f"{where}: path {path!r} must start with '/'")
        return errs
    if path.startswith(("/static/", "/hook/")):
        errs.append(f"{where}: path {path!r} clashes with reserved prefixes /static/ and /hook/")
    key = path.rstrip("/") or "/"
    if key in seen and seen[key] != decoy_id:
        errs.append(f"{where}: path {path!r} already used by decoy {seen[key]}")
    seen[key] = decoy_id
    return errs
