# SIEM integration

## Beacon sinks

| Sink | Config | Notes |
| --- | --- | --- |
| `jsonl` | `path` | Always keep one: it is the local record and what `decoyctl test --events-file` reads |
| `syslog` | `host`, `port`, `protocol` (`udp`/`tcp`) | RFC 5424, facility local4, app name `decoykit`, JSON message body |
| `splunk_hec` | `url`, `token_env`, `index`, `verify_tls` | Sourcetype `decoykit:event` |
| `webhook` | `url`, `header_name`, `header_value_env` | POSTs the event JSON, e.g. to a SOAR |

## Rendered detections

`decoyctl detections` writes, for the decoy types in your config:

| Output | Path | Deploy with |
| --- | --- | --- |
| Splunk saved searches | `build/detections/splunk/savedsearches.conf` | The `splunk-app/decoy_kit` app |
| Sentinel KQL + rule list | `build/detections/sentinel/*.kql`, `rules.json` | `modules/azure/sentinel-rules` |
| Sigma | `build/detections/sigma/*.yml` | `sigma convert -t <backend>` for Elastic, QRadar, Chronicle, etc. |

| Rule | Severity | Needs |
| --- | --- | --- |
| Decoy touched (beacon) | High | Beacon events in the SIEM |
| Kerberoasting of honey service account | High | DC 4769 |
| Honey admin authentication | Critical | DC 4624/4625/4648/4768/4771/4776 |
| Honey admin group change | High | DC 4728/4732/4756 |
| LAPS read on honey computer | High | DC 4662 + `--ad-values` |
| AWS honey key used | Critical | CloudTrail from the decoy account |
| AWS honey secret read | High | CloudTrail from production accounts |
| Honey service principal sign-in | Critical | Entra service principal sign-in logs |
| Key Vault honey secret read | High | Key Vault AuditEvent |
| Mail to canary record | Critical | Mail logs for the canary domain |
| Fake-win file opened | High | 4663 object-access audit on the share |

The Splunk searches assume indexes `deception`, `wineventlog`, `aws`, `azure` and `email`; field names follow the common Windows, AWS and Microsoft add-ons. Check them against your data before enabling.

## SOAR first actions

Every decoy alert is a true positive by design, so first actions can run automatically. Keep a crown-jewel exception list where automation pages a human instead.

| Alert | Automated first actions | Analyst within 15 minutes |
| --- | --- | --- |
| Cloud key, vault secret, service principal | Block source IP; revoke sessions of whoever read the secret; flag the repo, pipeline or host it came from | Trace how the file was reached; rotate nearby real secrets |
| Canary route, API decoy, honeypot | Block source at the WAF after about 10 minutes of capture | Check whether the source touched real apps |
| Honey AD account or LAPS | Isolate the requesting host; disable the requesting account | Treat as internal compromise; scope lateral movement |
| Document token, fake-win data, canary mail | Isolate the host that opened or copied it | Assume data exposure; start the data-incident process |

Test events carry `test=true` (beacon) or come from your named test account (AD, cloud). Route them to a test queue rather than suppressing them, so the pipeline is proven end to end.

## Other SIEMs

- **Elastic / OpenSearch:** ship the JSONL file with Filebeat or Fluent Bit, or send syslog; convert the Sigma rules.
- **QRadar, ArcSight, LogRhythm:** syslog sink plus a custom JSON parser; convert Sigma rules where a backend exists.
- **Chronicle / SecOps:** webhook or syslog via a forwarder; Sigma to YARA-L conversion.
