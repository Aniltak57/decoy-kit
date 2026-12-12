"""Render detections for each decoy into Splunk, Microsoft Sentinel and Sigma formats.

Rules are generated only for decoy types present in the config, and are filled
with the exact names, IDs and GUIDs of your decoys so they match nothing else.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Config
from ..generators.common import read_tf_outputs

NS = uuid.UUID("6f1c2a52-7a4e-4f7e-9a0b-6c1d5e3b2a10")
SPLUNK_SEV = {"critical": 5, "high": 4, "medium": 3}
SENTINEL_SEV = {"critical": "High", "high": "High", "medium": "Medium"}


@dataclass
class Rule:
    key: str
    title: str
    description: str
    severity: str
    tactics: list[str]
    techniques: list[str]
    splunk: str | None = None
    sentinel: str | None = None
    sigma: dict[str, Any] | None = field(default=None)

    @property
    def uid(self) -> str:
        return str(uuid.uuid5(NS, self.key))


def _q(values: list[str]) -> str:
    return ", ".join(json.dumps(v) for v in values)


def _splunk_in(field_name: str, values: list[str]) -> str:
    return f"{field_name} IN ({', '.join(json.dumps(v) for v in values)})"


def build_rules(cfg: Config, tf_outputs: Path | None = None, ad_values: Path | None = None,
                splunk_indexes: dict[str, str] | None = None) -> list[Rule]:
    idx = {"deception": "deception", "wineventlog": "wineventlog", "aws": "aws", "azure": "azure", "email": "email"}
    hec = next((s for s in cfg.sinks if s.get("type") == "splunk_hec"), None)
    if hec and hec.get("index"):
        idx["deception"] = hec["index"]
    idx.update(splunk_indexes or {})

    aws_out = read_tf_outputs(tf_outputs / "aws-honey-iam-key.json") if tf_outputs else {}
    az_out = read_tf_outputs(tf_outputs / "azure-honey-identity.json") if tf_outputs else {}
    ad_vals: dict[str, Any] = {}
    if ad_values and ad_values.is_file():
        ad_vals = json.loads(ad_values.read_text(encoding="utf-8-sig"))

    rules: list[Rule] = []

    # --- beacon -------------------------------------------------------------------
    beacon_types = {"credential_file", "canary_repo", "docx_token", "url_token", "dns_token", "fake_win_data",
                    "web_route", "api_decoy", "honeypot_portal", "aws_iam_key", "aws_secret"}
    if any(d.type in beacon_types for d in cfg.decoys):
        rules.append(Rule(
            key="beacon-decoy-hit",
            title="Decoy touched (decoy-kit beacon)",
            description="A decoy token, canary route, API decoy or honeypot was touched. No legitimate user or "
                        "system has a reason to do this. Check decoy_id in the decoy register.",
            severity="high",
            tactics=["CredentialAccess", "Discovery", "Collection"],
            techniques=["T1552", "T1595", "T1530"],
            splunk=(
                f'index={idx["deception"]} sourcetype="decoykit:event" '
                'event IN ("decoy_hit", "credential_submitted", "credential_used") '
                "| table _time decoy_id decoy_type event severity src_ip channel owner test detail.path detail.headers.User-Agent"
            ),
            sentinel=(
                'Syslog\n| where ProcessName == "decoykit"\n'
                '| extend e = parse_json(extract(@"(\\{.*\\})", 1, SyslogMessage))\n'
                '| where tostring(e.event) in ("decoy_hit", "credential_submitted", "credential_used")\n'
                "| project TimeGenerated, DecoyId = tostring(e.decoy_id), DecoyType = tostring(e.decoy_type),\n"
                "          Event = tostring(e.event), Severity = tostring(e.severity), SrcIp = tostring(e.src_ip),\n"
                "          Channel = tostring(e.channel), Owner = tostring(e.owner), IsTest = tobool(e.test), Detail = e.detail"
            ),
            sigma={
                "logsource": {"product": "decoykit", "service": "beacon"},
                "detection": {"selection": {"event": ["decoy_hit", "credential_submitted", "credential_used"]},
                              "condition": "selection"},
                "fields": ["decoy_id", "src_ip", "channel"],
            },
        ))

    # --- Active Directory ---------------------------------------------------------
    svc = cfg.of_type("ad_service_account")
    if svc:
        names = [d.get("sam_account_name") for d in svc]
        rules.append(Rule(
            key="ad-honey-spn-ticket",
            title="Service ticket requested for honey service account (Kerberoasting)",
            description="A Kerberos service ticket was requested for a decoy service account SPN. Typical of "
                        "Kerberoasting by an attacker or an automated framework.",
            severity="high", tactics=["CredentialAccess"], techniques=["T1558.003"],
            splunk=f"index={idx['wineventlog']} EventCode=4769 {_splunk_in('Service_Name', names)} "
                   "| table _time host Service_Name Account_Name Client_Address Ticket_Encryption_Type",
            sentinel=f"SecurityEvent\n| where EventID == 4769\n| where ServiceName in~ ({_q(names)})\n"
                     "| project TimeGenerated, Computer, ServiceName, TargetUserName, IpAddress, TicketEncryptionType",
            sigma={"logsource": {"product": "windows", "service": "security"},
                   "detection": {"selection": {"EventID": 4769, "ServiceName": names}, "condition": "selection"}},
        ))
    admins = cfg.of_type("ad_admin")
    if admins:
        names = [d.get("sam_account_name") for d in admins]
        rules.append(Rule(
            key="ad-honey-admin-auth",
            title="Authentication attempt with honey admin account",
            description="A logon, Kerberos or NTLM authentication involved a decoy admin account. The account "
                        "has no rights and denied logon hours, so every attempt is malicious or a test.",
            severity="critical", tactics=["CredentialAccess", "LateralMovement"], techniques=["T1078.002", "T1110"],
            splunk=f"index={idx['wineventlog']} EventCode IN (4624, 4625, 4648, 4768, 4771, 4776) "
                   f"({_splunk_in('Account_Name', names)} OR {_splunk_in('user', names)}) "
                   "| table _time host EventCode Account_Name Source_Network_Address Workstation_Name",
            sentinel="SecurityEvent\n| where EventID in (4624, 4625, 4648, 4768, 4771, 4776)\n"
                     f"| where TargetUserName in~ ({_q(names)}) or TargetAccount has_any ({_q(names)})\n"
                     "| project TimeGenerated, Computer, EventID, TargetUserName, IpAddress, WorkstationName",
            sigma={"logsource": {"product": "windows", "service": "security"},
                   "detection": {"selection": {"EventID": [4624, 4625, 4648, 4768, 4771, 4776],
                                               "TargetUserName": names}, "condition": "selection"}},
        ))
        groups = [d.get("group_name") for d in admins if d.get("group_name")]
        if groups:
            rules.append(Rule(
                key="ad-honey-group-change",
                title="Membership change on honey admin group",
                description="Someone changed membership of a decoy admin group. Attackers add themselves to "
                            "groups that look privileged.",
                severity="high", tactics=["Persistence", "PrivilegeEscalation"], techniques=["T1098"],
                splunk=f"index={idx['wineventlog']} EventCode IN (4728, 4732, 4756, 4729, 4733, 4757) "
                       f"{_splunk_in('Group_Name', groups)} | table _time host EventCode Group_Name Member_Name Account_Name",
                sentinel="SecurityEvent\n| where EventID in (4728, 4732, 4756, 4729, 4733, 4757)\n"
                         f"| where TargetUserName in~ ({_q(groups)})\n"
                         "| project TimeGenerated, Computer, EventID, Group = TargetUserName, MemberName, SubjectUserName",
                sigma={"logsource": {"product": "windows", "service": "security"},
                       "detection": {"selection": {"EventID": [4728, 4732, 4756, 4729, 4733, 4757],
                                                   "TargetUserName": groups}, "condition": "selection"}},
            ))
    laps = cfg.of_type("ad_laps_computer")
    if laps:
        guids = [c.get("object_guid") for c in ad_vals.get("laps_computers", []) if c.get("object_guid")]
        if guids:
            terms = [g.strip("{}").lower() for g in guids]
            rules.append(Rule(
                key="ad-honey-laps-read",
                title="LAPS password read on honey computer object",
                description="The LAPS password attribute of a decoy computer object was read (SACL audit, event "
                            "4662). Expected only from attackers enumerating local admin passwords.",
                severity="high", tactics=["CredentialAccess"], techniques=["T1555"],
                splunk=f"index={idx['wineventlog']} EventCode=4662 ("
                       + " OR ".join(f'Object_Name="*{t}*"' for t in terms)
                       + ") | table _time host Account_Name Object_Name Properties",
                sentinel=f"SecurityEvent\n| where EventID == 4662\n| where ObjectName has_any ({_q(terms)})\n"
                         "| project TimeGenerated, Computer, SubjectUserName, ObjectName, Properties",
                sigma={"logsource": {"product": "windows", "service": "security"},
                       "detection": {"selection": {"EventID": 4662, "ObjectName|contains": terms},
                                     "condition": "selection"}},
            ))
        else:
            rules.append(Rule(
                key="ad-honey-laps-read-pending",
                title="LAPS read detection pending (run Deploy-HoneyAD.ps1 first)",
                description="Re-render detections with --ad-values build/infra/ad-deployed.json after deploying "
                            "the AD decoys; the rule needs the decoy computer's objectGUID.",
                severity="medium", tactics=["CredentialAccess"], techniques=["T1555"],
            ))

    # --- AWS ---------------------------------------------------------------------
    keys = cfg.of_type("aws_iam_key")
    if keys:
        users = [d.get("user_name") for d in keys]
        key_ids = [v.get("access_key_id") for v in (aws_out.get("honey_keys") or {}).values() if v.get("access_key_id")]
        sp_extra = f" OR {_splunk_in('userIdentity.accessKeyId', key_ids)}" if key_ids else ""
        se_extra = f" or UserIdentityAccessKeyId in ({_q(key_ids)})" if key_ids else ""
        rules.append(Rule(
            key="aws-honey-key-used",
            title="AWS honey access key used",
            description="An API call was made with a decoy IAM user's access key. The key exists only in decoy "
                        "files and has no permissions.",
            severity="critical", tactics=["CredentialAccess", "InitialAccess"], techniques=["T1552.001", "T1078.004"],
            splunk=f"index={idx['aws']} sourcetype=aws:cloudtrail ({_splunk_in('userIdentity.userName', users)}{sp_extra}) "
                   "| table _time eventName eventSource sourceIPAddress userAgent errorCode awsRegion",
            sentinel=f"AWSCloudTrail\n| where UserIdentityUserName in ({_q(users)}){se_extra}\n"
                     "| project TimeGenerated, EventName, EventSource, SourceIpAddress, UserAgent, ErrorCode, AWSRegion",
            sigma={"logsource": {"product": "aws", "service": "cloudtrail"},
                   "detection": {"selection": {"userIdentity.userName": users}, "condition": "selection"}},
        ))
    secrets_ = cfg.of_type("aws_secret")
    if secrets_:
        names = [d.get("secret_name") for d in secrets_]
        rules.append(Rule(
            key="aws-honey-secret-read",
            title="AWS honey secret read",
            description="GetSecretValue was called on a decoy Secrets Manager secret that no workload reads.",
            severity="high", tactics=["CredentialAccess"], techniques=["T1555.006"],
            splunk=f"index={idx['aws']} sourcetype=aws:cloudtrail eventName=GetSecretValue ("
                   + " OR ".join(f'requestParameters.secretId="*{n}*"' for n in names)
                   + ") | table _time userIdentity.arn sourceIPAddress userAgent requestParameters.secretId",
            sentinel="AWSCloudTrail\n| where EventName == \"GetSecretValue\"\n"
                     f"| where RequestParameters has_any ({_q(names)})\n"
                     "| project TimeGenerated, UserIdentityArn, SourceIpAddress, UserAgent, RequestParameters",
            sigma={"logsource": {"product": "aws", "service": "cloudtrail"},
                   "detection": {"selection": {"eventName": "GetSecretValue", "requestParameters.secretId|contains": names},
                                 "condition": "selection"}},
        ))

    # --- Azure / Entra ID -------------------------------------------------------
    sps = cfg.of_type("azure_service_principal")
    if sps:
        names = [d.get("display_name") for d in sps]
        app_ids = [v.get("client_id") for v in (az_out.get("honey_apps") or {}).values() if v.get("client_id")]
        cond = f"AppId in ({_q(app_ids)})" if app_ids else f"ServicePrincipalName in~ ({_q(names)})"
        rules.append(Rule(
            key="azure-honey-sp-signin",
            title="Sign-in attempt by honey service principal",
            description="A decoy Entra ID service principal tried to sign in. Its secret exists only in decoy "
                        "files; the app has no permissions.",
            severity="critical", tactics=["CredentialAccess", "InitialAccess"], techniques=["T1078.004"],
            splunk=f'index={idx["azure"]} ({_splunk_in("appDisplayName", names)}'
                   + (f" OR {_splunk_in('appId', app_ids)}" if app_ids else "")
                   + ") | table _time appDisplayName appId ipAddress status.errorCode",
            sentinel=f"AADServicePrincipalSignInLogs\n| where {cond}\n"
                     "| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, Location, ResultType",
            sigma={"logsource": {"product": "azure", "service": "signinlogs"},
                   "detection": {"selection": {"AppDisplayName": names}, "condition": "selection"}},
        ))
    kvs = cfg.of_type("azure_kv_secret")
    if kvs:
        names = sorted({d.get("secret_name") for d in kvs})
        rules.append(Rule(
            key="azure-honey-kv-secret-read",
            title="Key Vault honey secret read",
            description="A decoy Key Vault secret that no workload uses was read.",
            severity="high", tactics=["CredentialAccess"], techniques=["T1555.006"],
            splunk=f'index={idx["azure"]} operationName="SecretGet" ('
                   + " OR ".join(f'id_s="*/secrets/{n}*"' for n in names)
                   + ") | table _time CallerIPAddress identity_claim_appid_g id_s",
            sentinel='AzureDiagnostics\n| where ResourceProvider == "MICROSOFT.KEYVAULT" and OperationName == "SecretGet"\n'
                     f"| where id_s has_any ({_q(['/secrets/' + n for n in names])})\n"
                     "| project TimeGenerated, Resource, CallerIPAddress, identity_claim_appid_g, id_s",
            sigma={"logsource": {"product": "azure", "service": "keyvault"},
                   "detection": {"selection": {"OperationName": "SecretGet", "id_s|contains": names},
                                 "condition": "selection"}},
        ))

    # --- data -------------------------------------------------------------------
    fakes = cfg.of_type("fake_win_data")
    if fakes:
        domains = sorted({d.get("canary_domain") for d in fakes})
        files = [d.get("filename") for d in fakes]
        rules.append(Rule(
            key="data-canary-mail",
            title="Mail sent to canary record address",
            description="Mail arrived for an address that exists only in decoy data. The data has left the "
                        "environment and is being used.",
            severity="critical", tactics=["Exfiltration"], techniques=["T1041", "T1567"],
            splunk=f"index={idx['email']} (" + " OR ".join(f'recipient="*@{d}"' for d in domains) + ") "
                   "| table _time sender recipient subject src_ip",
            sentinel="EmailEvents\n"
                     f"| where RecipientEmailAddress has_any ({_q(['@' + d for d in domains])})\n"
                     "| project TimeGenerated, SenderFromAddress, RecipientEmailAddress, Subject, SenderIPv4",
        ))
        rules.append(Rule(
            key="data-fake-win-file-read",
            title="Fake-win data file opened (file share audit)",
            description="The decoy data export was opened or copied. Requires object-access auditing (4663) on "
                        "the share or folder where the file lives.",
            severity="high", tactics=["Collection"], techniques=["T1039"],
            splunk=f"index={idx['wineventlog']} EventCode=4663 ("
                   + " OR ".join(f'Object_Name="*{f}"' for f in files)
                   + ") | table _time host Account_Name Object_Name Accesses",
            sentinel=f"SecurityEvent\n| where EventID == 4663\n| where ObjectName has_any ({_q(files)})\n"
                     "| project TimeGenerated, Computer, SubjectUserName, ObjectName, AccessList",
            sigma={"logsource": {"product": "windows", "service": "security"},
                   "detection": {"selection": {"EventID": 4663, "ObjectName|endswith": files},
                                 "condition": "selection"}},
        ))
    return rules


# ------------------------------------------------------------------------- writers


def write_splunk(rules: list[Rule], out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    stanzas = ["# Generated by decoy-kit. Copy into an app's default/ or local/ directory."]
    for r in rules:
        if not r.splunk:
            continue
        stanzas.append(
            f"\n[decoy-kit - {r.title}]\n"
            f"description = {r.description}\n"
            f"search = {r.splunk}\n"
            "enableSched = 1\n"
            "cron_schedule = */5 * * * *\n"
            "dispatch.earliest_time = -6m\n"
            "dispatch.latest_time = now\n"
            "counttype = number of events\n"
            "relation = greater than\n"
            "quantity = 0\n"
            "alert.track = 1\n"
            "alert.digest_mode = 0\n"
            f"alert.severity = {SPLUNK_SEV.get(r.severity, 4)}\n"
            "alert.suppress = 0\n"
        )
    p = out / "savedsearches.conf"
    p.write_text("\n".join(stanzas) + "\n")
    return p


def write_sentinel(rules: list[Rule], out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    items = []
    for r in rules:
        if not r.sentinel:
            continue
        (out / f"{r.key}.kql").write_text(f"// {r.title}\n// {r.description}\n{r.sentinel}\n")
        items.append({
            "name": r.uid,
            "display_name": f"decoy-kit - {r.title}",
            "description": r.description,
            "severity": SENTINEL_SEV.get(r.severity, "High"),
            "query": r.sentinel,
            "tactics": r.tactics,
            "techniques": [t.split(".")[0] for t in r.techniques],
        })
    p = out / "rules.json"
    p.write_text(json.dumps(items, indent=2) + "\n")
    return p


def _yaml(value: Any, indent: int = 0) -> str:
    """Tiny YAML emitter for Sigma rules (dicts, lists, scalars)."""
    pad = "  " * indent
    if isinstance(value, dict):
        lines = []
        for k, v in value.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:\n{_yaml(v, indent + 1)}")
            else:
                lines.append(f"{pad}{k}: {_scalar(v)}")
        return "\n".join(lines)
    if isinstance(value, list):
        return "\n".join(f"{pad}- {_scalar(v)}" for v in value)
    return f"{pad}{_scalar(value)}"


def _scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list) and not v:
        return "[]"
    return json.dumps(str(v))


def write_sigma(rules: list[Rule], out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for r in rules:
        if not r.sigma:
            continue
        doc: dict[str, Any] = {
            "title": f"decoy-kit - {r.title}",
            "id": r.uid,
            "status": "experimental",
            "description": r.description,
            "author": "decoy-kit",
            "tags": [f"attack.{t.lower()}" for t in r.techniques],
            "logsource": r.sigma["logsource"],
            "detection": r.sigma["detection"],
            "falsepositives": ["Authorised decoy tests (check the test flag or change ticket)"],
            "level": r.severity,
        }
        if "fields" in r.sigma:
            doc["fields"] = r.sigma["fields"]
        p = out / f"{r.key}.yml"
        p.write_text(_yaml(doc) + "\n")
        written.append(p)
    return written


def write_all(cfg: Config, out: Path, tf_outputs: Path | None = None, ad_values: Path | None = None) -> list[Rule]:
    rules = build_rules(cfg, tf_outputs, ad_values)
    write_splunk(rules, out / "splunk")
    write_sentinel(rules, out / "sentinel")
    write_sigma(rules, out / "sigma")
    return rules
