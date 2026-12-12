# Contributing

Thanks for helping. A few ground rules:

1. **Defensive only.** New decoy types must detect or slow attackers on the operator's own assets. No exploitation, hack-back or data collection beyond what a defender needs.
2. **No new runtime dependencies** for the beacon. It faces attackers and must stay small and stdlib-only.
3. **Every decoy type ships with its detection**: a renderer entry for Splunk, Sentinel and Sigma where the log source exists, and a test.
4. **Tests and lint pass:** `pip install -e ".[dev]" && ruff check src tests && pytest`.
5. Terraform: `terraform fmt -recursive modules/` before committing. PowerShell: no PSScriptAnalyzer errors.

## Adding a decoy type

1. Add it to `DECOY_TYPES` in `src/decoykit/config.py` with required fields and its layer.
2. Generator in `src/decoykit/generators/` (and token purposes in `tokens.PURPOSES` if it calls home).
3. Beacon route if it is served over HTTP or DNS.
4. Detection in `src/decoykit/detections/__init__.py`.
5. Register text in `generators/register.py` (`ALERT_SOURCE`).
6. Docs in `docs/decoy-catalogue.md` and an example entry in `config/decoys.example.toml`.
7. Tests.
