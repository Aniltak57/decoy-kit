# decoy-kit

Self-hosted deception for catching automated and AI-driven intrusions early: honeytokens, canary web routes, API tarpits, a honeypot portal, and Active Directory, AWS and Azure decoys, with ready-made detections for Splunk, Microsoft Sentinel and Sigma.

Everything runs on your own infrastructure. No SaaS, no data leaves your network except the alerts you send to your own SIEM.

## Why

Agentic offensive frameworks automate the attack chain, from recon to exfiltration, at machine speed. They harvest every secret they find and test it immediately. They scrape JavaScript bundles and API specs for hidden routes, Kerberoast every SPN, and keep going until they reach their goal.

That behaviour makes them easy to catch with decoys. A decoy is an asset no legitimate user or system ever touches, so **any touch is a high-confidence alert** that needs no tuning and fires early in the intrusion.

## What you get

| Layer | Decoy | Catches | Alert source |
| --- | --- | --- | --- |
| Code | `credential_file`: `.env`, AWS `credentials`, `appsettings.json`, `config.bak` with powerless real keys, a DNS-token DB host and an HTTP-token webhook | Secret harvesting from repos, CI and file systems | Beacon + cloud audit logs |
| Code | `canary_repo`: a Git repo with backdated history that "removed" a secrets file (still in history) | Secret scanning of internal Git | Beacon + cloud audit logs |
| Cloud | `aws_iam_key`: IAM user with deny-all and one access key, in an isolated account | Use of leaked AWS keys | CloudTrail |
| Cloud | `aws_secret`: Secrets Manager secret nothing reads | Secret harvesting | CloudTrail `GetSecretValue` |
| Identity | `azure_service_principal`: Entra ID app with a secret and no permissions | Use of leaked Azure credentials | Service principal sign-in logs |
| Cloud | `azure_kv_secret`: Key Vault secret nothing reads | Secret harvesting | Key Vault `SecretGet` |
| Data | `docx_token`: Word document that calls home when opened | Snooping on file shares | Beacon |
| Data | `url_token`, `dns_token`: URLs and hostnames for wikis, configs, tickets | Recon of internal docs | Beacon (HTTP / DNS) |
| Data | `fake_win_data`: synthetic customer export with canary rows | Bulk collection and exfiltration | Canary mailbox, beacon, file audit |
| Web | `web_route`: hidden admin login referenced in JS bundles and robots.txt | Route discovery and credential stuffing | Beacon |
| Web | `api_decoy`: internal export endpoint in your OpenAPI spec, with an endless tarpit | API discovery and scraping | Beacon |
| Web | `honeypot_portal`: internet-facing admin portal | Opportunistic and targeted login attempts | Beacon |
| Identity | `ad_service_account`: Kerberoastable account with an SPN | Kerberoasting | DC event 4769 |
| Identity | `ad_admin`: privileged-looking account with no rights | Spraying and credential use | DC 4624/4625/4768/4771/4776 |
| Identity | `ad_laps_computer`: computer object with audited LAPS attribute | LAPS harvesting | DC event 4662 |

## How it fits together

```mermaid
flowchart LR
    subgraph Decoys["Decoys you plant"]
        F[Credential files<br/>canary repo<br/>Word / URL / DNS tokens<br/>fake-win data]
        W[Canary routes<br/>API tarpit<br/>honeypot portal]
        C[AWS keys and secrets<br/>Azure SP and Key Vault]
        A[AD service account<br/>admin, LAPS computer]
    end
    F -- HTTP / DNS callback --> B[decoy-kit beacon]
    W -- proxied by nginx / WAF --> B
    C -- CloudTrail / Entra / KV logs --> S[(Your SIEM)]
    C -. optional EventBridge push .-> B
    A -- DC Security log --> S
    B -- syslog / Splunk HEC / webhook --> S
    S -- rendered rules --> I[P1 incident<br/>SOAR containment]
```

- **`decoyctl`** reads one config file (`config/decoys.toml`) and generates every artifact, the decoy register, the inputs for the platform modules, and the detections.
- **The beacon** is a small Python service (standard library only) that receives token callbacks, serves canary routes and the tarpit, and sends events to your SIEM.
- **Platform modules** create the decoys that live in your directory and clouds: PowerShell for AD, Terraform for AWS, Azure and Sentinel rules.
- **Detections** are rendered from your config, so they match your decoys' exact names, IDs and GUIDs and nothing else.

## Quick start

Requirements: Python 3.11+, git. For platform modules: RSAT AD PowerShell, Terraform 1.5+.

```bash
git clone <this repo> && cd decoy-kit
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

cp config/decoys.example.toml config/decoys.toml      # edit names, owners, placements, sinks
export DECOYKIT_TOKEN_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
export DECOYKIT_TEST_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(16))")
export DECOYKIT_HOOK_KEY=$(python3 -c "import secrets; print(secrets.token_hex(24))")

decoyctl validate
decoyctl generate                 # artifacts, register, infra inputs in build/
decoyctl detections               # Splunk, Sentinel, Sigma in build/detections/
decoyctl beacon                   # or: docker compose -f deploy/docker/docker-compose.yml up -d
decoyctl test --events-file ./var/events.jsonl
```

Store the three secrets in your vault. Changing `DECOYKIT_TOKEN_SECRET` invalidates every planted token.

The full rollout (cloud and AD modules, wiring routes into real sites, SIEM onboarding, go-live checks) is in **[docs/quickstart.md](docs/quickstart.md)**.

## Documentation

| Doc | Contents |
| --- | --- |
| [docs/quickstart.md](docs/quickstart.md) | Step-by-step deployment, end to end |
| [docs/creation-process.md](docs/creation-process.md) | The 9-step lifecycle every decoy follows |
| [docs/decoy-catalogue.md](docs/decoy-catalogue.md) | Every decoy type: config fields, placement advice, caveats |
| [docs/architecture.md](docs/architecture.md) | Components, event schema, security design of the beacon |
| [docs/siem-integration.md](docs/siem-integration.md) | Sinks, Splunk, Sentinel, Sigma, other SIEMs, SOAR actions |
| [docs/operations.md](docs/operations.md) | Run state: cadence, triggers for new or retired decoys, metrics |
| [docs/rules-of-engagement-template.md](docs/rules-of-engagement-template.md) | Governance template to sign before go-live |
| [modules/active-directory](modules/active-directory/README.md), [modules/aws](modules/aws/README.md), [modules/azure](modules/azure/README.md), [splunk-app](splunk-app/README.md) | Platform modules |

## Repository layout

```
config/            example configuration
src/decoykit/      CLI, beacon, generators, detection renderer
modules/           active-directory (PowerShell), aws and azure (Terraform)
splunk-app/        sourcetype and app skeleton for Splunk
deploy/            Docker, systemd and nginx files
docs/              guides and templates
tests/             pytest suite
```

## Safety by design

- **Defensive only.** Decoys observe and slow attackers on your own assets. Nothing connects back to attacker systems.
- **No real data.** Fake-win data is synthetic; canary rows use a domain you own. Cloud keys are real but powerless: deny-all, isolated account, no permissions.
- **Passwords are never stored.** The beacon records submitted usernames and password length only.
- **No markers on decoys.** Nothing on a decoy says it is one. The register and deployed-state files are the only record: keep them restricted.
- **Test touches are labelled.** `decoyctl test` sends a secret header, and the resulting events carry `test=true`.

Read [SECURITY.md](SECURITY.md) before deploying, and sign the [rules of engagement](docs/rules-of-engagement-template.md) with Legal, HR and your DPO.

## Status

Version 0.1.0. The Python CLI and beacon are covered by the test suite and an end-to-end smoke test in CI. The PowerShell and Terraform modules are parsed, linted and validated in CI. Test them in a lab tenant and domain before production, as with any change to identity and cloud infrastructure.

## Licence

MIT. See [LICENSE](LICENSE).
