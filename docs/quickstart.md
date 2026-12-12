# Quick start: deploying decoy-kit end to end

This guide takes you from an empty checkout to live, monitored decoys. Follow the order: **register, then alert, then plant**. A decoy is never planted before its alert has been tested.

## 0. Before you start

- [ ] Rules of engagement signed by Legal and the CISO ([template](rules-of-engagement-template.md)).
- [ ] HR / works council and DPO review done for internal decoys (AD accounts, document tokens, canary records).
- [ ] Pentest and bug bounty scope updated; triage team briefed.
- [ ] A named owner per decoy (Cloud, AppSec, IAM/AD, Data, SOC).

## 1. Install and configure

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
cp config/decoys.example.toml config/decoys.toml
```

Edit `config/decoys.toml`:

1. `organisation.name`.
2. `beacon.public_base_url`: a dull hostname you control, e.g. `https://assets-legacy.<yourdomain>`. Tokens call this URL.
3. `beacon.health_path`: something unguessable.
4. `beacon.dns.zone`: a subdomain you can delegate to the beacon (e.g. `t.<yourdomain>`), or set `enabled = false` and remove `dns_token` decoys.
5. Sinks: keep `jsonl`, and enable at least one of `syslog`, `splunk_hec`, `webhook`.
6. Decoys: rename everything to match **your** naming conventions, set owners and placements, delete what you don't need.

Create the secrets and keep them in your vault:

```bash
export DECOYKIT_TOKEN_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
export DECOYKIT_TEST_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(16))")
export DECOYKIT_HOOK_KEY=$(python3 -c "import secrets; print(secrets.token_hex(24))")
decoyctl validate
```

## 2. Run the beacon

Pick one:

- **Docker:** `cp deploy/docker/env.example deploy/docker/.env` (fill it in), then `docker compose -f deploy/docker/docker-compose.yml up -d --build`. Add the Docker bridge range to `trusted_proxies`.
- **systemd:** follow the header of `deploy/systemd/decoy-kit-beacon.service`.

Put it behind TLS with `deploy/nginx/beacon-site.conf` and point DNS for the `public_base_url` host at it. For DNS tokens, add an `NS` record delegating your token zone to the beacon host and forward UDP 53 to the listener.

Check: `curl -s https://<host><health_path>` returns `ok`.

## 3. Cloud decoys (Terraform)

Generate the module inputs, then apply ([AWS](../modules/aws/README.md), [Azure](../modules/azure/README.md)):

```bash
decoyctl generate
# AWS honey keys, in the isolated decoy account
terraform -chdir=modules/aws/honey-iam-key init
terraform -chdir=modules/aws/honey-iam-key apply -var-file=$PWD/build/infra/aws-honey-iam-key.auto.tfvars.json
mkdir -p build/tf-outputs
terraform -chdir=modules/aws/honey-iam-key output -json > build/tf-outputs/aws-honey-iam-key.json
# AWS honey secrets, in each production account
terraform -chdir=modules/aws/honey-secret init
terraform -chdir=modules/aws/honey-secret apply -var-file=$PWD/build/infra/aws-honey-secret.auto.tfvars.json -var region=<region>
# Azure honey identities and Key Vault secrets
terraform -chdir=modules/azure/honey-identity init
terraform -chdir=modules/azure/honey-identity apply -var-file=$PWD/build/infra/azure-honey-identity.auto.tfvars.json -var subscription_id=<id>
terraform -chdir=modules/azure/honey-identity output -json > build/tf-outputs/azure-honey-identity.json
```

`build/tf-outputs/` now contains live (powerless) credentials. Restrict it.

## 4. Active Directory decoys

On a management host with RSAT, as a delegated admin ([details](../modules/active-directory/README.md)):

```powershell
.\modules\active-directory\Deploy-HoneyAD.ps1 -ConfigPath .\build\infra\ad-decoys.json -WhatIf
.\modules\active-directory\Deploy-HoneyAD.ps1 -ConfigPath .\build\infra\ad-decoys.json
```

Confirm the DC audit policy listed in the module README is enforced.

## 5. Render artifacts and detections with real values

```bash
decoyctl generate   --tf-outputs build/tf-outputs
decoyctl detections --tf-outputs build/tf-outputs --ad-values build/infra/ad-deployed.json
```

## 6. Deploy detections

- **Splunk:** copy `build/detections/splunk/savedsearches.conf` into `splunk-app/decoy_kit/default/` and install the app ([details](../splunk-app/README.md)).
- **Sentinel:** `terraform -chdir=modules/azure/sentinel-rules apply -var subscription_id=<id> -var log_analytics_workspace_id=<id>`.
- **Anything else:** convert `build/detections/sigma/*.yml` with your Sigma backend (`sigma convert -t <backend> ...`).

Attach your SOAR first actions to each rule (see [siem-integration.md](siem-integration.md#soar-first-actions)).

## 7. Test every alert before planting

```bash
decoyctl test --beacon-url https://<host> --events-file /var/log/decoy-kit/events.jsonl
```

```powershell
.\modules\active-directory\Test-HoneyAD.ps1 -StatePath .\build\infra\ad-deployed.json
```

For cloud decoys, make one call with each honey key from a lab host (`aws sts get-caller-identity` is not enough: use `aws s3 ls`), and one sign-in attempt with the honey service principal. Each must produce a P1 incident within 5 minutes.

## 8. Plant and record

Use `build/PLACEMENT.md` (restricted):

| Decoy | How to plant |
| --- | --- |
| Credential files | Commit to 2-3 internal repos in plausible paths; add one CI/CD variable |
| Canary repo | `git remote add origin <internal url> && git push -u origin main` |
| Word / URL tokens | Upload to shares and wiki pages that hold similar real content |
| DNS token hostnames | Use in configs, connection strings, runbooks |
| Fake-win data | Copy to a share or bucket with a matching name; enable object-read auditing; route the canary domain to a monitored mailbox |
| Canary routes | Add `build/web/frontend-config-snippet.js` to the front-end bundle, append `robots.txt.append`, include `nginx-decoy-locations.conf` in the site's server block |
| API decoy | Merge `build/web/openapi-<id>.yaml` into the public spec |

Then update `build/decoy-register.csv` (status `live`, test date, result) and store it with the deployed-state files.

## 9. Hand over

- [ ] Every decoy tested end to end and live.
- [ ] SOC trained on decoy-hit triage.
- [ ] Monthly health check and quarterly refresh scheduled ([operations.md](operations.md)).
