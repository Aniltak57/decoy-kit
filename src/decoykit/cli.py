"""decoyctl: generate, register, test and serve decoys."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__, tokens
from .config import ConfigError, load


def _cfg(args: argparse.Namespace):
    return load(args.config)


def cmd_validate(args: argparse.Namespace) -> int:
    cfg = _cfg(args)
    cfg.token_secret()
    by_layer: dict[str, int] = {}
    for d in cfg.decoys:
        by_layer[d.layer] = by_layer.get(d.layer, 0) + 1
    print(f"OK: {len(cfg.decoys)} decoys, {len(cfg.sinks)} sinks")
    for layer, n in sorted(by_layer.items()):
        print(f"  {layer:<9} {n}")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    from .generators import generate_all

    cfg = _cfg(args)
    secret = cfg.token_secret()
    out = Path(args.out)
    tf = Path(args.tf_outputs) if args.tf_outputs else None
    artifacts, warnings = generate_all(cfg, secret, out, tf, args.beacon_upstream)
    print(f"Generated artifacts for {len(artifacts)} decoys in {out}/")
    print(f"  register:  {out / 'decoy-register.csv'}")
    print(f"  placement: {out / 'PLACEMENT.md'}  (restricted)")
    print(f"  infra:     {out / 'infra'}/")
    if warnings:
        print(f"\n{len(warnings)} warning(s):")
        for w in warnings:
            print(f"  ! {w}")
    return 0


def cmd_detections(args: argparse.Namespace) -> int:
    from .detections import write_all

    cfg = _cfg(args)
    out = Path(args.out)
    rules = write_all(cfg, out, Path(args.tf_outputs) if args.tf_outputs else None,
                      Path(args.ad_values) if args.ad_values else None)
    print(f"Rendered {len(rules)} rules into {out}/ (splunk, sentinel, sigma)")
    for r in rules:
        print(f"  [{r.severity:<8}] {r.title}")
    return 0


def cmd_tokens(args: argparse.Namespace) -> int:
    from .generators.register import token_artifacts

    cfg = _cfg(args)
    secret = cfg.token_secret()
    for d in cfg.decoys:
        for t in token_artifacts(cfg, secret, d):
            print(f"{d.id}\t{d.type}\t{t}")
    return 0


def cmd_beacon(args: argparse.Namespace) -> int:
    from .beacon import serve

    cfg = _cfg(args)
    if args.port:
        cfg.beacon["http_port"] = args.port
    serve(cfg)
    return 0


def _request(url: str, method: str = "GET", headers: dict[str, str] | None = None,
             data: bytes | None = None, timeout: float = 30) -> int:
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            resp.read()
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def cmd_test(args: argparse.Namespace) -> int:
    """Touch every HTTP-reachable decoy with a test marker and check the events log."""
    cfg = _cfg(args)
    secret = cfg.token_secret()
    test_secret = cfg.env_value(cfg.beacon, "test_header_secret_env")
    if not test_secret:
        print(f"Set {cfg.beacon.get('test_header_secret_env')} so test touches are flagged test=true.", file=sys.stderr)
        return 2
    base = args.beacon_url.rstrip("/")
    hdr = {"X-Decoy-Test": test_secret, "User-Agent": f"decoyctl-test/{__version__}"}
    started = time.time()
    plan: list[tuple[str, str, str, bytes | None]] = []
    for d in cfg.decoys:
        if d.type in tokens.PURPOSES and d.type != "dns_token":
            for purpose in tokens.PURPOSES[d.type]:
                if purpose == "dns":
                    continue
                url = tokens.http_url(cfg, secret, d.id, purpose, "/test.png").replace(cfg.public_base_url, base)
                plan.append((d.id, "GET", url, None))
        elif d.type == "web_route":
            plan.append((d.id, "GET", base + d.get("paths")[0], None))
        elif d.type == "api_decoy":
            plan.append((d.id, "GET", base + d.get("path") + "?page=1", None))
        elif d.type == "honeypot_portal":
            plan.append((d.id, "POST", base + "/login", b"username=decoy-test&password=x"))
    hook_key = cfg.env_value(cfg.beacon, "hook_api_key_env")
    for d in cfg.decoys:
        if d.get("hook_name") and hook_key:
            body = json.dumps({"source": "decoyctl.test", "detail": {"eventName": "TestTouch",
                                                                      "sourceIPAddress": "192.0.2.10"}}).encode()
            plan.append((d.id, "POST", f"{base}/hook/{d.get('hook_name')}", body))

    results: list[tuple[str, str, int]] = []
    for decoy_id, method, url, body in plan:
        h = dict(hdr)
        if "/hook/" in url:
            h["X-Decoy-Key"] = hook_key or ""
            h["Content-Type"] = "application/json"
        elif body:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        status = _request(url, method, h, body, timeout=args.timeout)
        results.append((decoy_id, url, status))
        print(f"  {decoy_id:<6} {method:<4} {status}  {url}")

    if not args.events_file:
        print("\nTouches sent. Confirm a P1 incident per decoy in your SIEM (events carry test=true).")
        return 0

    time.sleep(1)
    seen: set[str] = set()
    path = Path(args.events_file)
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("test") and ev.get("decoy_id"):
                ts = ev.get("ts", "")
                if ts and _iso_to_epoch(ts) >= started - 5:
                    seen.add(ev["decoy_id"])
    expected = {r[0] for r in results}
    missing = sorted(expected - seen)
    print(f"\nEvents recorded for {len(expected & seen)}/{len(expected)} decoys touched.")
    if missing:
        print("No event for: " + ", ".join(missing))
        return 1
    print("All touched decoys produced events.")
    return 0


def _iso_to_epoch(ts: str) -> float:
    from datetime import datetime

    try:
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return 0.0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="decoyctl", description="Self-hosted deception toolkit.")
    p.add_argument("--version", action="version", version=f"decoy-kit {__version__}")
    p.add_argument("-c", "--config", default=os.environ.get("DECOYKIT_CONFIG", "config/decoys.toml"),
                   help="path to decoys.toml (default: $DECOYKIT_CONFIG or config/decoys.toml)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("validate", help="check the configuration").set_defaults(fn=cmd_validate)

    g = sub.add_parser("generate", help="generate decoy artifacts, register and infra inputs")
    g.add_argument("-o", "--out", default="build")
    g.add_argument("--tf-outputs", help="directory with `terraform output -json` files")
    g.add_argument("--beacon-upstream", default="http://127.0.0.1:8080",
                   help="beacon URL as seen from your reverse proxies (for nginx snippets)")
    g.set_defaults(fn=cmd_generate)

    d = sub.add_parser("detections", help="render Splunk, Sentinel and Sigma rules")
    d.add_argument("-o", "--out", default="build/detections")
    d.add_argument("--tf-outputs")
    d.add_argument("--ad-values", help="ad-deployed.json written by Deploy-HoneyAD.ps1")
    d.set_defaults(fn=cmd_detections)

    sub.add_parser("tokens", help="list token URLs, hostnames and routes").set_defaults(fn=cmd_tokens)

    b = sub.add_parser("beacon", help="run the beacon service")
    b.add_argument("--port", type=int)
    b.set_defaults(fn=cmd_beacon)

    t = sub.add_parser("test", help="touch every HTTP decoy with a test marker")
    t.add_argument("--beacon-url", default="http://127.0.0.1:8080")
    t.add_argument("--events-file", help="local JSONL log to verify events were recorded")
    t.add_argument("--timeout", type=float, default=30)
    t.set_defaults(fn=cmd_test)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        return args.fn(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
