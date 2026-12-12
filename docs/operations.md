# Operations

After go-live the SOC owns the decoy estate as part of normal operations. Outside of real incident response, it takes about 2 person-days a month.

## Cadence

| Activity | Cadence | Owner | How |
| --- | --- | --- | --- |
| Triage decoy hits | As they happen | SOC analysts | Each hit is a P1; check `decoy_id` in the register |
| Health check: every decoy still alerts | Monthly | SOC engineer | `decoyctl test` + `Test-HoneyAD.ps1` + one cloud test call |
| Review hit log, tune exclusions | Monthly | Detection engineer | Local JSONL log, SIEM |
| Refresh: rotate tokens, update timestamps, check believability | Quarterly | Decoy owners | Edit config, `decoyctl generate`, re-plant |
| Purple-team re-test | Twice a year | Red team + SOC | Automated tooling against staging and agreed production scope |
| Report to CISO | Quarterly | SOC lead | Hits, time to incident, coverage, refreshes |

## Events that trigger a new, changed or retired decoy

| Event | Action | Within | Owner |
| --- | --- | --- | --- |
| New internet-facing app or major release | Add a canary route and, if the app has an API spec, a decoy endpoint | Before go-live | AppSec |
| New cloud account, subscription or vault | Plant honey keys and a vault honey secret | 2 weeks | Cloud platform |
| New code platform, repo group or CI system | Add a honeytoken variable and a canary repo | 2 weeks | AppSec |
| New AD domain, forest or major OU change | Add a honey service account and honey admin | 30 days | IT / AD |
| Purple team reaches a crown-jewel asset with no decoy on the path | Design a decoy for that path | 30 days | SOC lead |
| New advisory on an attacker technique you don't cover | Assess and, if relevant, design a new decoy | 30 days | Detection engineer |
| Decoy hit in a real incident | Retire as burned; replace with a fresh variant | When the incident closes | Decoy owner |
| Decoy named outside the need-to-know group | Retire and replace | 5 working days | Decoy owner |
| Health check: decoy no longer alerts | Fix; treat as a control failure | 2 working days | SOC engineer |
| Neighbouring asset decommissioned | Retire or move the decoy | With the change | Decoy owner |

## Metrics

| Metric | Target |
| --- | --- |
| Layers (code, cloud, web, identity, data) with a live, tested decoy | 5 of 5 |
| Time from decoy hit to SIEM incident | 5 minutes or less |
| Time from decoy hit to containment (internal decoys) | 15 minutes or less |
| Unexplained internal hits after tuning | 0 |
| Purple-team runs where a decoy fired before a crown-jewel asset was touched | 100% |
| Decoys refreshed in the last quarter | 100% |

## Retirement

1. Remove the decoy (`Remove-HoneyAD.ps1`, `terraform destroy -target=...`, delete the file or route).
2. **Keep its detection enabled for 90 days.** Harvested credentials and tickets are often used weeks later.
3. Mark it `retired` in the register with the date and reason.
4. If it was burned, create a variant through the [creation process](creation-process.md).
