"""Fake-win data: a synthetic customer export seeded with canary records.

Canary rows carry email addresses on a domain you control. Route that domain
to a monitored mailbox (catch-all): any mail arriving there means the data
left your environment. A portal_link column points at an HTTP token, so
anyone following a link from the file also raises an alert.
"""

from __future__ import annotations

import csv
from pathlib import Path

from .. import tokens
from ..config import Config, Decoy
from . import synthetic
from .common import rng_for


def write(cfg: Config, secret: bytes, decoy: Decoy, out: Path) -> tuple[Path, list[str]]:
    rng = rng_for(secret, decoy.id)
    rows = int(decoy.get("rows", 5000))
    n_canary = min(int(decoy.get("canary_rows", 20)), rows)
    domain = decoy.get("canary_domain")
    link = tokens.http_url(cfg, secret, decoy.id, "url", "/account")
    canary_positions = set(rng.sample(range(rows), n_canary))
    canary_emails: list[str] = []

    out.mkdir(parents=True, exist_ok=True)
    path = out / decoy.get("filename")
    fields = ["customer_id", "first_name", "last_name", "email", "phone", "city", "plan",
              "account_balance", "created", "portal_link"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for i in range(rows):
            rec = synthetic.customer_record(rng, i)
            if i in canary_positions:
                tag = tokens.derive(secret, decoy.id, f"row{i}")[:6]
                local = f"{rec['first_name']}.{rec['last_name']}".lower().replace("'", "").replace("ü", "u")
                rec["email"] = f"{local}.{tag}@{domain}"
                canary_emails.append(rec["email"])
            rec["portal_link"] = f"{link}?id={rec['customer_id']}"
            w.writerow(rec)
    return path, canary_emails
