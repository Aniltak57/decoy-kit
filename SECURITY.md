# Security

## Reporting a vulnerability

Please report vulnerabilities in decoy-kit privately through GitHub's **Report a vulnerability** (Security Advisories) on this repository. Do not open public issues for security problems.

## Intended use

decoy-kit is a defensive tool for organisations to place decoys on **assets they own or operate**, with the approval described in the [rules of engagement template](docs/rules-of-engagement-template.md). It does not include, and will not accept contributions of, features that attack, exploit or connect back to systems outside the operator's control.

## Deployment hardening checklist

- [ ] The beacon runs on its own host or segment with no route into production.
- [ ] TLS terminates at nginx or a WAF; the beacon port is bound to localhost or a private interface.
- [ ] `DECOYKIT_TOKEN_SECRET`, `DECOYKIT_TEST_SECRET` and `DECOYKIT_HOOK_KEY` are in a secrets manager, not in shell history or the repo.
- [ ] `config/decoys.toml`, `build/`, Terraform state and outputs, and `ad-deployed.json` are stored in a restricted location, never in a public repository.
- [ ] Honey cloud keys live in an isolated, empty account with deny-all policies.
- [ ] The health path is unguessable.
- [ ] Remote sinks use TLS (Splunk HEC, webhook) or a trusted network path (syslog).
- [ ] Decoy names contain nothing that marks them as decoys.

## Data handled

The beacon records source IP addresses, request metadata and submitted usernames of whoever touches a decoy. It never stores submitted passwords. Agree retention with your Data Protection Officer.
