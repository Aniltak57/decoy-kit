"""Canary Git repository with believable, backdated history.

The secrets file is committed and later "removed", so it stays in history:
exactly what secret scanners and AI agents look for.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from ..config import Config, Decoy
from . import credfiles
from .common import Credentials, rng_for

README = """# {name}

Terraform for the legacy core platform (VPC, IAM roles, backup jobs).

> **Deprecated.** Being migrated to the new platform repo. Do not apply from
> this repo without checking with Platform Engineering.

## Usage

```bash
source .env.production
terraform init
terraform plan -var-file=prod.tfvars
```
"""

MAIN_TF = """terraform {
  required_version = ">= 1.3"
  backend "s3" {
    bucket = "tfstate-core-legacy"
    key    = "core/terraform.tfstate"
    region = "eu-west-1"
  }
}

provider "aws" {
  region = var.region
}

module "backup" {
  source         = "./modules/backup"
  schedule       = "cron(0 2 * * ? *)"
  retention_days = 35
}
"""

VARIABLES_TF = """variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "environment" {
  type    = string
  default = "prod"
}
"""

BACKUP_TF = """resource "aws_backup_plan" "nightly" {
  name = "core-nightly"
  rule {
    rule_name         = "nightly"
    target_vault_name = "core-vault"
    schedule          = var.schedule
    lifecycle {
      delete_after = var.retention_days
    }
  }
}

variable "schedule" {}
variable "retention_days" {}
"""

DEPLOY_SH = """#!/usr/bin/env bash
set -euo pipefail
# Loads production credentials and applies the plan.
source "$(dirname "$0")/../.env.production"
terraform -chdir="$(dirname "$0")/.." apply -var-file=prod.tfvars
"""

GITIGNORE = ".terraform/\n*.tfstate\n*.tfstate.backup\n.env*\n"


def _commit(repo: Path, message: str, author: str, when: datetime) -> None:
    name, _, email = author.partition("<")
    env = dict(os.environ)
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S+0000")
    env.update({
        "GIT_AUTHOR_NAME": name.strip(),
        "GIT_AUTHOR_EMAIL": email.rstrip(">").strip(),
        "GIT_COMMITTER_NAME": name.strip(),
        "GIT_COMMITTER_EMAIL": email.rstrip(">").strip(),
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_DATE": stamp,
    })
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, env=env, capture_output=True)
    subprocess.run(["git", "commit", "-q", "--no-gpg-sign", "-m", message], cwd=repo, check=True, env=env,
                   capture_output=True)


def write(cfg: Config, secret: bytes, decoy: Decoy, creds: Credentials, out: Path) -> tuple[Path, list[str]]:
    if shutil.which("git") is None:
        raise RuntimeError("git is required to build the canary repository")
    name = decoy.get("repo_name")
    repo = out / name
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True, capture_output=True)

    rng = rng_for(secret, decoy.id, "history")
    authors = decoy.get("authors") or ["Platform Team <platform@example.com>"]
    months = int(decoy.get("months_of_history", 18))
    start = datetime.now(UTC) - timedelta(days=30 * months)
    end = datetime.now(UTC) - timedelta(days=60)
    span = (end - start).total_seconds()

    # Credential files for this repo use the repo's own tokens (decoy id = repo decoy).
    secrets_files, warnings = credfiles.render(cfg, secret, _as_credfile(decoy), creds)
    env_file = secrets_files.get(".env.production", "")
    tfvars_lines = ['environment = "prod"', 'region      = "eu-west-1"']

    def s1() -> None:
        (repo / "README.md").write_text(README.format(name=name))
        (repo / "main.tf").write_text(MAIN_TF)
        (repo / "variables.tf").write_text(VARIABLES_TF)

    def s2() -> None:
        (repo / "modules/backup").mkdir(parents=True, exist_ok=True)
        (repo / "modules/backup/main.tf").write_text(BACKUP_TF)

    def s3() -> None:
        (repo / "scripts").mkdir(exist_ok=True)
        (repo / "scripts/deploy.sh").write_text(DEPLOY_SH)
        (repo / ".env.production").write_text(env_file)
        (repo / "prod.tfvars").write_text("\n".join(tfvars_lines) + "\n")

    def s4() -> None:
        tf = (repo / "main.tf").read_text().replace("retention_days = 35", "retention_days = 45")
        (repo / "main.tf").write_text(tf)

    def s5() -> None:
        (repo / ".env.production").unlink()
        (repo / ".gitignore").write_text(GITIGNORE)

    def s6() -> None:
        (repo / "README.md").write_text(README.format(name=name) + "\nMigration ticket: PLAT-1184\n")

    steps = [
        ("Initial import of core platform terraform", s1),
        ("Add backup module", s2),
        ("Add deploy script and prod config", s3),
        ("Increase backup retention to 45 days", s4),
        ("Remove env file from repo, add gitignore", s5),
        ("Mark repo as deprecated", s6),
    ]
    fractions = sorted(rng.random() for _ in steps)
    for (msg, fn), frac in zip(steps, fractions, strict=True):
        fn()
        when = start + timedelta(seconds=span * frac)
        when = when.replace(hour=rng.randint(9, 18), minute=rng.randint(0, 59), second=rng.randint(0, 59))
        _commit(repo, msg, rng.choice(authors), when)
    if not env_file:
        warnings.append(f"{decoy.id}: no credentials were available for the repo's .env.production")
    return repo, warnings


def _as_credfile(decoy: Decoy) -> Decoy:
    raw = dict(decoy.raw)
    raw.setdefault("formats", ["env"])
    return Decoy(id=decoy.id, type="canary_repo", owner=decoy.owner, placement=decoy.placement, raw=raw)
