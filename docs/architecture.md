# Architecture

## Components

| Component | Code | Runs where |
| --- | --- | --- |
| `decoyctl` CLI | `src/decoykit/cli.py` | Admin workstation or CI runner |
| Generators | `src/decoykit/generators/` | Called by `decoyctl generate` |
| Detection renderer | `src/decoykit/detections/` | Called by `decoyctl detections` |
| Beacon (HTTP + DNS) | `src/decoykit/beacon/` | A small VM or container, behind nginx / WAF |
| AD module | `modules/active-directory/*.ps1` | Management host with RSAT |
| Cloud modules | `modules/aws`, `modules/azure` | Terraform runner |

## Tokens

Token IDs are derived, not stored:

```
token = HMAC-SHA256(DECOYKIT_TOKEN_SECRET, "<decoy_id>:<purpose>")[:20 hex]
```

The CLI and the beacon compute the same tokens from the same config and secret, so there is no token database to protect, back up or sync. Each decoy has its own tokens per purpose (`doc`, `url`, `dns`), so a hit tells you exactly which artifact leaked. Rotating the secret retires every token at once.

HTTP tokens look like `https://<public host>/static/<token>/<anything>`. DNS tokens look like `<label>.<token>.<zone>`.

## Beacon request routing

1. `health_path`: 200, never logged.
2. `POST /hook/<name>` with header `X-Decoy-Key`: cloud push events (EventBridge). Wrong key returns 404.
3. `/static/<token>/...`: token hit. Images get a 1x1 pixel; anything else a stock 404.
4. Configured `web_route` paths: login page or 401 challenge; POSTed usernames are recorded.
5. Configured `api_decoy` prefixes: 401 JSON, or the tarpit.
6. `honeypot_portal`: `/`, `/login`, `/index.html`, `/admin`.
7. Everything else: stock nginx 404; logged locally as `unmatched_request` (info).

## Event schema

```json
{
  "ts": "2026-12-12T11:42:55.123+00:00",
  "event": "decoy_hit | credential_submitted | credential_used | honeypot_view | unmatched_request | unknown_token",
  "decoy_id": "D11",
  "decoy_type": "web_route",
  "layer": "web",
  "owner": "AppSec",
  "severity": "critical | high | medium | info",
  "src_ip": "198.51.100.7",
  "channel": "http_token | http_route | http_api | honeypot | cloud_hook | dns",
  "test": false,
  "organisation": "Example Corp",
  "detail": { "method": "POST", "path": "/admin-legacy/login", "headers": {"User-Agent": "..."},
              "submitted_username": "admin", "password_length": 12 },
  "suppressed_since_last": 0,
  "kit": "decoy-kit",
  "kit_version": "0.1.0"
}
```

## Delivery and suppression

- Every event goes to the local JSONL log.
- Events with a decoy and severity `high` or `critical` (and all test events) go to the remote sinks: syslog (RFC 5424, UDP or TCP), Splunk HEC, or a generic webhook.
- Remote delivery runs on a background thread with retries, so a slow SIEM never stalls the beacon.
- Per `(decoy_id, src_ip)`, at most one remote alert per `alerting.suppress_seconds` (default 300). The next alert reports `suppressed_since_last`. Test events are never suppressed.

## Security design of the beacon

The beacon faces attackers by design, so it is kept small and boring:

- Python standard library only: no third-party dependencies to patch.
- Runs as an unprivileged user, read-only root filesystem in Docker, systemd sandboxing.
- Request bodies are capped (`max_body_bytes`), sockets time out after 30 s, and the tarpit has per-IP and global concurrency caps.
- Passwords submitted to fake logins are never written anywhere; only their length is kept.
- `X-Forwarded-For` is honoured only from `trusted_proxies`.
- Responses imitate a stock nginx (`Server: nginx`, stock 404 page).
- Terminate TLS at nginx or your WAF in front of it. Put the beacon on its own host or segment: it should have no route into production.
