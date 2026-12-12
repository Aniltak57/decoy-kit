"""Token derivation.

Tokens are derived with HMAC-SHA256 from a secret and the decoy id, so they
need no state: the beacon and the generators compute the same values from the
same config. Changing the secret invalidates every planted token.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass

from .config import Config

TOKEN_LEN = 20
TOKEN_RE = re.compile(rf"^[0-9a-f]{{{TOKEN_LEN}}}$")

# Decoy types that call home over HTTP or DNS using a token.
HTTP_TOKEN_TYPES = ("docx_token", "url_token", "credential_file", "canary_repo", "fake_win_data")
DNS_TOKEN_TYPES = ("dns_token", "credential_file", "canary_repo")


@dataclass(frozen=True)
class TokenRef:
    decoy_id: str
    purpose: str


def derive(secret: bytes, decoy_id: str, purpose: str = "") -> str:
    msg = f"{decoy_id}:{purpose}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()[:TOKEN_LEN]


def http_url(cfg: Config, secret: bytes, decoy_id: str, purpose: str = "", suffix: str = "") -> str:
    token = derive(secret, decoy_id, purpose)
    suffix = suffix if suffix.startswith("/") or not suffix else "/" + suffix
    return f"{cfg.public_base_url}/static/{token}{suffix}"


def dns_name(cfg: Config, secret: bytes, decoy_id: str, label: str = "", purpose: str = "") -> str:
    zone = str(cfg.dns.get("zone", "")).strip(".")
    token = derive(secret, decoy_id, purpose or "dns")
    prefix = f"{_dns_label(label)}." if label else ""
    return f"{prefix}{token}.{zone}"


def _dns_label(label: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]", "-", label.lower()).strip("-")
    return cleaned[:40] or "host"


# Purposes used by each generator. Kept in one place so the beacon knows them.
PURPOSES: dict[str, tuple[str, ...]] = {
    "docx_token": ("doc",),
    "url_token": ("url",),
    "credential_file": ("url", "dns"),
    "canary_repo": ("url", "dns"),
    "fake_win_data": ("url",),
    "dns_token": ("dns",),
}


def lookup_table(cfg: Config, secret: bytes) -> dict[str, TokenRef]:
    """Map every token the config can produce to its decoy and purpose."""
    table: dict[str, TokenRef] = {}
    for d in cfg.decoys:
        for purpose in PURPOSES.get(d.type, ()):
            table[derive(secret, d.id, purpose)] = TokenRef(d.id, purpose)
    return table
