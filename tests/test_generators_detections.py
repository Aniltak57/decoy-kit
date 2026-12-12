from __future__ import annotations

import csv
import json
import subprocess
import zipfile

from decoykit.detections import build_rules, write_all
from decoykit.generators import generate_all

from .conftest import requires_git


@requires_git
def test_generate_all_embeds_credentials_and_tokens(cfg, tmp_path, tf_outputs):
    secret = cfg.token_secret()
    out = tmp_path / "build"
    artifacts, warnings = generate_all(cfg, secret, out, tf_outputs)
    assert warnings == []

    env = (out / "decoys/D01/.env.production").read_text()
    assert "AKIAUNITTEST00000001" in env and "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" in env
    assert "https://assets-legacy.example.com/static/" in env and ".t.example.com:5432" in env
    assert (out / "decoys/D01/credentials").is_file()
    json.loads((out / "decoys/D01/appsettings.Production.json").read_text())

    # the canary repo keeps the env file in history but not in the working tree
    repo = out / "decoys/D03/infra-terraform-legacy"
    assert not (repo / ".env.production").exists()
    history = subprocess.run(["git", "-C", str(repo), "log", "--all", "-p"], capture_output=True, text=True).stdout
    assert "AKIAUNITTEST00000001" in history
    assert len(subprocess.run(["git", "-C", str(repo), "log", "--format=%H"], capture_output=True,
                              text=True).stdout.split()) == 6

    # the Word token links (not embeds) a picture from the beacon
    with zipfile.ZipFile(out / "decoys/D07/VPN-config-2025.docx") as z:
        rels = z.read("word/_rels/document.xml.rels").decode()
        assert 'TargetMode="External"' in rels and "/static/" in rels
        assert "r:link=" in z.read("word/document.xml").decode()

    rows = list(csv.DictReader((out / "decoys/D10/customer_export_full.csv").open()))
    assert len(rows) == 5000
    assert sum(r["email"].endswith("@example-canary.com") for r in rows) == 20

    nginx = (out / "web/nginx-decoy-locations.conf").read_text().splitlines()
    assert sum(line.startswith("location") for line in nginx) == 3
    ad = json.loads((out / "infra/ad-decoys.json").read_text())
    assert ad["service_accounts"][0]["spn"].startswith("MSSQLSvc/")
    reg = list(csv.DictReader((out / "decoy-register.csv").open()))
    assert {r["decoy_id"] for r in reg} == {d.id for d in cfg.decoys}


@requires_git
def test_generation_is_repeatable(cfg, tmp_path, tf_outputs):
    secret = cfg.token_secret()
    generate_all(cfg, secret, tmp_path / "a", tf_outputs)
    generate_all(cfg, secret, tmp_path / "b", tf_outputs)
    for rel in ("decoys/D01/.env.production", "decoys/D10/customer_export_full.csv"):
        assert (tmp_path / "a" / rel).read_bytes() == (tmp_path / "b" / rel).read_bytes()


def test_detections_render_for_every_platform(cfg, tmp_path, tf_outputs):
    ad_values = tmp_path / "ad-deployed.json"
    ad_values.write_text(json.dumps({"laps_computers": [{"decoy_id": "D16",
                                                          "object_guid": "3f2504e0-4f89-11d3-9a0c-0305e82c3301"}]}))
    rules = write_all(cfg, tmp_path / "det", tf_outputs, ad_values)
    keys = {r.key for r in rules}
    assert {"beacon-decoy-hit", "ad-honey-spn-ticket", "ad-honey-admin-auth", "ad-honey-laps-read",
            "aws-honey-key-used", "azure-honey-sp-signin", "azure-honey-kv-secret-read"} <= keys

    spl = (tmp_path / "det/splunk/savedsearches.conf").read_text()
    assert spl.count("[decoy-kit - ") == len([r for r in rules if r.splunk])
    assert 'Service_Name IN ("svc-backup-sql")' in spl

    sentinel = json.loads((tmp_path / "det/sentinel/rules.json").read_text())
    sp = next(r for r in sentinel if "service principal" in r["display_name"])
    assert "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" in sp["query"]
    assert len({r["name"] for r in sentinel}) == len(sentinel)

    laps = (tmp_path / "det/sigma/ad-honey-laps-read.yml").read_text()
    assert "3f2504e0-4f89-11d3-9a0c-0305e82c3301" in laps and "level: \"high\"" in laps


def test_sigma_rules_are_valid_yaml(cfg, tmp_path):
    yaml = __import__("pytest").importorskip("yaml")
    write_all(cfg, tmp_path / "det")
    for f in (tmp_path / "det/sigma").glob("*.yml"):
        doc = yaml.safe_load(f.read_text())
        assert doc["title"].startswith("decoy-kit - ")
        assert "condition" in doc["detection"] and doc["logsource"]


def test_laps_rule_waits_for_ad_values(cfg):
    keys = {r.key for r in build_rules(cfg)}
    assert "ad-honey-laps-read-pending" in keys and "ad-honey-laps-read" not in keys
