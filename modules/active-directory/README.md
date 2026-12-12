# Active Directory decoys

Three decoy types, created by `Deploy-HoneyAD.ps1` from `build/infra/ad-decoys.json`:

| Type | What is created | What it catches | Event |
| --- | --- | --- | --- |
| `ad_service_account` | User with an attractive SPN and a 64-character random password | Kerberoasting | 4769 |
| `ad_admin` | User with an admin-sounding name in a privileged-sounding group that has no rights; logon hours all denied | Password spraying, credential use, group tampering | 4624, 4625, 4768, 4771, 4776, 4728/4732/4756 |
| `ad_laps_computer` | Computer object with a SACL that audits reads of the LAPS password attributes | LAPS password harvesting | 4662 |

## Prerequisites

- RSAT Active Directory module, Domain Admin or delegated create rights on the target OUs.
- Advanced audit policy on **all domain controllers** (via GPO, *Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration*):

| Subcategory | Setting | Needed for |
| --- | --- | --- |
| Account Logon > Audit Kerberos Service Ticket Operations | Success, Failure | 4769 |
| Account Logon > Audit Kerberos Authentication Service | Success, Failure | 4768, 4771 |
| Account Logon > Audit Credential Validation | Success, Failure | 4776 |
| Logon/Logoff > Audit Logon | Success, Failure | 4624, 4625 |
| DS Access > Audit Directory Service Access | Success | 4662 |
| Account Management > Audit Security Group Management | Success | 4728, 4732, 4756 |

- DC Security logs shipped to the SIEM (Splunk UF / Windows TA, Sentinel AMA `SecurityEvent`, or equivalent). Microsoft Defender for Identity users can also tag the decoy users as **honeytoken** entities.

## Deploy

```powershell
.\Deploy-HoneyAD.ps1 -ConfigPath ..\..\build\infra\ad-decoys.json -WhatIf   # preview
.\Deploy-HoneyAD.ps1 -ConfigPath ..\..\build\infra\ad-decoys.json
```

This writes `ad-deployed.json` (object GUIDs). Then render the LAPS rule with the real GUIDs:

```bash
decoyctl detections --ad-values build/infra/ad-deployed.json --tf-outputs build/tf-outputs
```

## Test, then go live

```powershell
.\Test-HoneyAD.ps1 -StatePath ..\..\build\infra\ad-deployed.json
```

Each touch should become a P1 incident within 5 minutes. Record the result in the decoy register.

## Retire

```powershell
.\Remove-HoneyAD.ps1 -StatePath ..\..\build\infra\ad-deployed.json -DecoyId D14 -WhatIf
```

Removal matches on objectGUID, never on name. Keep the detections running for 90 days after retirement.

## Notes and false positives

- Decoys carry no marker attribute. `ad-deployed.json` is the only record: store it with the restricted register.
- Admin tools that read *all* attributes of every computer (`Get-ADComputer -Properties *` across the domain, some inventory products) also read the LAPS attribute and raise 4662. Exclude those service accounts by name after checking them.
- Pick names that match your conventions. An account called `honeypot` or a group with no history fools nobody.
