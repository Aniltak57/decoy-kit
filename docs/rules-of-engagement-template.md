# Deception programme: rules of engagement (template)

> Adapt to your organisation, then have it signed by the CISO and Legal, and reviewed by HR / works council and the Data Protection Officer, **before** any decoy goes live.

**Organisation:** ______________________  **Programme owner:** ______________________  **Version / date:** ________

## 1. Purpose

The organisation deploys decoys (honeytokens, decoy accounts, decoy systems and decoy data) on its own assets to detect unauthorised access early and with high confidence, and to slow automated attackers.

## 2. Scope

- In scope: assets owned or operated by the organisation, listed in the decoy register.
- Out of scope: third-party systems, customer environments, personal devices, and any system the organisation does not control.

## 3. Rules

1. **Own assets only; no hack-back.** Decoys observe and slow attackers. They never run code on, connect back to, or interfere with external systems.
2. **Synthetic data only.** No real customer, employee or credential data is placed in any decoy. Canary records use domains and addresses the organisation owns.
3. **Powerless credentials.** Credentials in decoys grant no access to any real resource.
4. **No path to production.** Decoy hosts are isolated from production networks.
5. **Need to know.** The decoy register and deployed-state files are restricted to the SOC leads and decoy owners.
6. **No passwords stored.** Credentials submitted to decoy logins are never stored; only the username and password length are recorded.
7. **Change control.** Each decoy is added, changed and retired through a change ticket.
8. **Retention.** Decoy event data is kept for ____ months (proposed: 12), then deleted.

## 4. Employee monitoring

Internal decoys (for example decoy accounts and documents on file shares) may detect employees accessing resources they have no business need for. This monitoring is covered by the employee monitoring notice dated ________. Investigations of employees follow the existing HR investigation procedure.

## 5. Security testing programmes

- Internal penetration tests: decoys are ☐ excluded from scope ☐ in scope, with testers briefed under NDA.
- Public bug bounty: external decoys are ☐ out of scope ☐ in scope. Triage handles a researcher's decoy hit as a report, not a breach.

## 6. Response

Every decoy alert is treated as a P1 incident. Pre-approved automated containment is limited to the actions in the SOAR playbooks; crown-jewel systems on the exception list require a human decision.

## 7. Sign-off

| Role | Name | Signature | Date |
| --- | --- | --- | --- |
| CISO | | | |
| Legal | | | |
| HR / works council | | | |
| Data Protection Officer | | | |
| Programme owner (SOC lead) | | | |
