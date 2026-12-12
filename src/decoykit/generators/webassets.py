"""Snippets that wire canary web routes and API decoys into real applications."""

from __future__ import annotations

import json
from pathlib import Path

from ..config import Config, Decoy


def js_snippet(paths: list[str]) -> str:
    entries = ",\n".join(f'  legacy{i or ""}: {json.dumps(p)}' for i, p in enumerate(paths))
    return (
        "// Add to a front-end config module so the routes ship in the production bundle.\n"
        "// Do not link them from the UI.\n"
        "export const adminEndpoints = {\n" + entries + "\n};\n"
    )


def robots_lines(paths: list[str]) -> str:
    return "".join(f"Disallow: {p.rstrip('/')}/\n" for p in paths)


def nginx_snippet(cfg: Config, web: list[Decoy], api: list[Decoy], portal: Decoy | None, upstream: str) -> str:
    out = [
        "# decoy-kit: proxy canary routes from a real site to the beacon.",
        "# Include inside the server {} block of each site listed in the decoy's placement.",
        "# The beacon must list this proxy's address in beacon.trusted_proxies.",
        "",
    ]
    for d in web:
        for p in d.get("paths", []):
            out += [
                f"location = {p} {{",
                f"    proxy_pass {upstream};",
                "    proxy_set_header Host $host;",
                "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                "}",
            ]
    for d in api:
        p = d.get("path").rstrip("/")
        out += [
            f"location ^~ {p} {{",
            f"    proxy_pass {upstream};",
            "    proxy_set_header Host $host;",
            "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "    proxy_read_timeout 60s;",
            "}",
        ]
    if portal:
        out += [
            "",
            "# Honeypot portal: a dedicated server block (its own hostname), everything proxied.",
            "# server {",
            "#     listen 443 ssl;",
            "#     server_name admin-portal-legacy.example.com;",
            "#     location / {",
            f"#         proxy_pass {upstream};",
            "#         proxy_set_header Host $host;",
            "#         proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "#     }",
            "# }",
        ]
    return "\n".join(out) + "\n"


def openapi_fragment(decoy: Decoy) -> str:
    path = decoy.get("path")
    method = str(decoy.get("method", "GET")).lower()
    return f"""# Merge into the `paths:` section of the public OpenAPI spec.
  {path}:
    {method}:
      tags: [internal]
      summary: Export customer records (internal)
      description: Paginated export used by the reporting pipeline. Requires an internal service token.
      operationId: internalExportCustomers
      security:
        - bearerAuth: []
      parameters:
        - name: page
          in: query
          schema: {{ type: integer, minimum: 1 }}
      responses:
        "200":
          description: A page of customer records
        "401":
          description: Missing or invalid token
"""


def write(cfg: Config, out: Path, upstream: str = "http://127.0.0.1:8080") -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    web = cfg.of_type("web_route")
    api = cfg.of_type("api_decoy")
    portals = cfg.of_type("honeypot_portal")
    written: list[Path] = []
    all_paths = [p for d in web for p in d.get("paths", [])]
    if web:
        p = out / "frontend-config-snippet.js"
        p.write_text(js_snippet(all_paths))
        written.append(p)
        p = out / "robots.txt.append"
        p.write_text(robots_lines([d.get("paths")[0] for d in web]))
        written.append(p)
    if web or api or portals:
        p = out / "nginx-decoy-locations.conf"
        p.write_text(nginx_snippet(cfg, web, api, portals[0] if portals else None, upstream))
        written.append(p)
    for d in api:
        p = out / f"openapi-{d.id}.yaml"
        p.write_text(openapi_fragment(d))
        written.append(p)
    return written
