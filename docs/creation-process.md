# Decoy creation process

Every decoy, at launch and later, goes through the same nine steps. The rule that matters most: **the alert is built and tested before the decoy is planted**, so no decoy is ever live without monitoring.

```mermaid
flowchart LR
    I[1 Identify] --> D[2 Design] --> A[3 Approve] --> B[4 Build alert] --> C[5 Create decoy]
    C --> T{6 Test}
    T -- fail --> B
    T -- pass --> G[7 Go live] --> O[8 Operate] --> R[9 Retire]
    R -- replace a burned decoy --> I
```

| Step | What happens | Who | Output or gate | decoy-kit support |
| --- | --- | --- | --- | --- |
| 1 Identify | Choose the attacker behaviour and the path to an asset the decoy should catch. Inputs: threat intel, ATT&CK techniques, purple-team gaps, new assets | SOC lead, detection engineer | Decoy request: behaviour, target path, layer | [Decoy catalogue](decoy-catalogue.md) |
| 2 Design | Pick type and placement. Make it blend in: real naming conventions, plausible age and history, content like its neighbours. Define what counts as a touch and which log records it | Decoy owner | Design card | Config entry in `decoys.toml` |
| 3 Approve | Check against the rules of engagement: synthetic data, no working credentials, no path to production, HR and privacy review for internal decoys. Add to the restricted register with a change ticket | SOC lead | Register entry, approved change | `decoyctl validate`, `decoy-register.csv` |
| 4 Build alert | Create the analytic rule and SOAR first actions | Detection and SOAR engineers | Rule and playbook deployed | `decoyctl detections` |
| 5 Create decoy | Build in isolation: empty account, no permissions, synthetic content | Decoy owner | Built, not yet planted | `decoyctl generate`, Terraform, `Deploy-HoneyAD.ps1` |
| 6 Test | Controlled test touch. P1 incident in 5 minutes or less, playbook runs. On failure, back to step 4 | SOC engineer | Test record | `decoyctl test`, `Test-HoneyAD.ps1` |
| 7 Go live | Plant in the final location, confirm the rule is enabled, record the exact placement | Decoy owner, SOC engineer | Live decoy | `PLACEMENT.md` |
| 8 Operate | Triage hits; monthly health check; quarterly refresh | SOC analysts, decoy owner | Health and hit log | [Operations](operations.md) |
| 9 Retire | When burned, exposed or its neighbour is decommissioned: remove it, **keep the alert 90 days**, replace it with a fresh variant | Decoy owner, detection engineer | Register closed; replacement request | `Remove-HoneyAD.ps1`, `terraform destroy -target` |

Creating a new decoy this way takes roughly 2 to 5 person-days, depending on type.

## Design checklist (step 2)

- [ ] Name follows the conventions of its neighbours (repos, accounts, vaults, files).
- [ ] Age and history are believable: backdated commits, file timestamps, an account description.
- [ ] Nothing on the decoy marks it as a decoy (no "honey", "canary", "decoy" in names, tags or descriptions).
- [ ] The touch is unambiguous: one log source records it, and no legitimate process touches it.
- [ ] Known false-positive sources are listed (inventory scanners, backup agents, admin scripts).

## Retiring a burned decoy (step 9)

A decoy is burned once it is hit in a real incident or named anywhere outside the need-to-know group. Retire it and create a **variant**, not a copy: new name, new token, new location. Attackers share what they learn about decoys.
