"""Shared helpers for generators: deterministic randomness and Terraform outputs."""

from __future__ import annotations

import json
import logging
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import tokens
from ..config import Config, Decoy

log = logging.getLogger("decoykit.generate")


def rng_for(secret: bytes, decoy_id: str, purpose: str = "seed") -> random.Random:
    """Stable randomness per decoy, so regenerating yields identical artifacts."""
    return random.Random(tokens.derive(secret, decoy_id, purpose))


def read_tf_outputs(path: Path) -> dict[str, Any]:
    """Read `terraform output -json` output into {name: value}."""
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {k: (v.get("value") if isinstance(v, dict) and "value" in v else v) for k, v in data.items()}


@dataclass
class Credentials:
    """Cloud credentials that decoys embed, keyed by decoy id."""

    aws: dict[str, dict[str, str]]
    azure: dict[str, dict[str, str]]

    @classmethod
    def load(cls, tf_dir: Path | None) -> Credentials:
        aws: dict[str, dict[str, str]] = {}
        azure: dict[str, dict[str, str]] = {}
        if tf_dir:
            aws_out = read_tf_outputs(tf_dir / "aws-honey-iam-key.json")
            for decoy_id, creds in (aws_out.get("honey_keys") or {}).items():
                aws[decoy_id] = creds
            az_out = read_tf_outputs(tf_dir / "azure-honey-identity.json")
            for decoy_id, creds in (az_out.get("honey_apps") or {}).items():
                azure[decoy_id] = creds
        return cls(aws=aws, azure=azure)

    def for_embeds(self, cfg: Config, decoy: Decoy) -> tuple[dict[str, str] | None, dict[str, str] | None, list[str]]:
        """Return (aws_creds, azure_creds, warnings) for a decoy's `embeds` list."""
        aws_c = az_c = None
        warnings: list[str] = []
        for ref in decoy.get("embeds", []) or []:
            target = cfg.decoy(ref)
            if target.type == "aws_iam_key":
                aws_c = self.aws.get(ref)
                if not aws_c:
                    warnings.append(f"{decoy.id}: no Terraform output for {ref} (aws_iam_key); AWS keys left out")
            elif target.type == "azure_service_principal":
                az_c = self.azure.get(ref)
                if not az_c:
                    warnings.append(
                        f"{decoy.id}: no Terraform output for {ref} (azure_service_principal); Azure secret left out"
                    )
        return aws_c, az_c, warnings
