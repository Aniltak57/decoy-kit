"""HTTP beacon: token callbacks, canary web routes, API tarpit, honeypot portal, cloud hooks.

Built on the standard library so it runs anywhere Python 3.11+ runs. Put it
behind a reverse proxy (nginx, a WAF or a load balancer) for TLS and for
proxying canary routes from your real applications.
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import logging
import random
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .. import tokens
from ..config import Config, Decoy
from ..events import Dispatcher, build_sinks, make_event
from ..generators import synthetic
from . import pages

log = logging.getLogger("decoykit.beacon")

STATIC_RE = re.compile(rf"^/static/([0-9a-f]{{{tokens.TOKEN_LEN}}})(/.*)?$")
HOOK_RE = re.compile(r"^/hook/([A-Za-z0-9_-]{1,64})$")
CAPTURED_HEADERS = ("User-Agent", "Referer", "Host", "X-Forwarded-For", "Accept-Language", "Origin")
ALERT_SEVERITIES = {"high", "critical"}


class BeaconApp:
    """Routing tables and shared state, built once from the config."""

    def __init__(self, cfg: Config, dispatcher: Dispatcher | None = None) -> None:
        self.cfg = cfg
        self.secret = cfg.token_secret()
        self.token_table = tokens.lookup_table(cfg, self.secret)
        self.dispatcher = dispatcher or Dispatcher(
            build_sinks(cfg.sinks), int(cfg.alerting.get("suppress_seconds", 300))
        )
        self.org = str(cfg.organisation.get("name", ""))
        self.health_path = str(cfg.beacon.get("health_path"))
        self.max_body = int(cfg.beacon.get("max_body_bytes", 65536))
        self.log_unmatched = bool(cfg.beacon.get("log_unmatched", True))
        self.server_header = str(cfg.beacon.get("server_header", "nginx"))
        self.test_secret = cfg.env_value(cfg.beacon, "test_header_secret_env")
        self.hook_key = cfg.env_value(cfg.beacon, "hook_api_key_env")
        self.trusted_proxies = [ipaddress.ip_network(p, strict=False) for p in cfg.beacon.get("trusted_proxies", [])]

        self.routes: dict[str, Decoy] = {}  # exact path -> web_route decoy
        for d in cfg.of_type("web_route"):
            for p in d.get("paths", []):
                self.routes[p.rstrip("/") or "/"] = d
        self.api: dict[str, Decoy] = {d.get("path").rstrip("/"): d for d in cfg.of_type("api_decoy")}
        portals = cfg.of_type("honeypot_portal")
        self.portal: Decoy | None = portals[0] if portals else None
        self.hooks: dict[str, Decoy] = {d.get("hook_name"): d for d in cfg.decoys if d.get("hook_name")}

        tp = cfg.tarpit
        self.tarpit_min = float(tp["min_delay_seconds"])
        self.tarpit_max = float(tp["max_delay_seconds"])
        self.tarpit_per_ip = int(tp["max_concurrent_per_ip"])
        self._tarpit_total = threading.BoundedSemaphore(int(tp["max_concurrent_total"]))
        self._tarpit_ips: dict[str, int] = {}
        self._tarpit_lock = threading.Lock()

    # -- helpers -----------------------------------------------------------
    def client_ip(self, peer: str, xff: str | None) -> str:
        if not xff or not self._is_trusted(peer):
            return peer
        for hop in reversed([h.strip() for h in xff.split(",") if h.strip()]):
            if not self._is_trusted(hop):
                return hop
        return peer

    def _is_trusted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.trusted_proxies)

    def is_test(self, header_value: str | None) -> bool:
        return bool(self.test_secret and header_value and hmac.compare_digest(header_value, self.test_secret))

    def record(self, *, event: str, decoy: Decoy | None, severity: str, src_ip: str, channel: str,
               detail: dict[str, Any], test: bool) -> None:
        ev = make_event(
            event=event,
            decoy_id=decoy.id if decoy else None,
            decoy_type=decoy.type if decoy else None,
            severity=severity,
            src_ip=src_ip,
            channel=channel,
            detail=detail,
            test=test,
            org=self.org,
        )
        if decoy:
            ev["owner"] = decoy.owner
            ev["layer"] = decoy.layer
        alert = decoy is not None and (severity in ALERT_SEVERITIES or test)
        self.dispatcher.emit(ev, alert=alert)

    def tarpit_acquire(self, ip: str) -> bool:
        with self._tarpit_lock:
            if self._tarpit_ips.get(ip, 0) >= self.tarpit_per_ip:
                return False
            if not self._tarpit_total.acquire(blocking=False):
                return False
            self._tarpit_ips[ip] = self._tarpit_ips.get(ip, 0) + 1
            return True

    def tarpit_release(self, ip: str) -> None:
        with self._tarpit_lock:
            n = self._tarpit_ips.get(ip, 1) - 1
            if n <= 0:
                self._tarpit_ips.pop(ip, None)
            else:
                self._tarpit_ips[ip] = n
            self._tarpit_total.release()


class BeaconHandler(BaseHTTPRequestHandler):
    app: BeaconApp  # set on the subclass created by make_server
    protocol_version = "HTTP/1.1"
    timeout = 30

    # -- plumbing --------------------------------------------------------------
    def version_string(self) -> str:
        return self.app.server_header

    def log_message(self, fmt: str, *args: Any) -> None:  # route access logs to logging
        log.debug("%s - %s", self.client_address[0], fmt % args)

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def _send(self, status: int, body: bytes | str, ctype: str = "text/html; charset=utf-8",
              headers: dict[str, str] | None = None) -> None:
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        length = max(0, min(length, self.app.max_body))
        return self.rfile.read(length) if length else b""

    def _base_detail(self, body: bytes) -> dict[str, Any]:
        hdrs = {h: (self.headers.get(h) or "")[:512] for h in CAPTURED_HEADERS if self.headers.get(h)}
        return {
            "method": self.command,
            "path": self.path[:2048],
            "headers": hdrs,
            "body_bytes": len(body),
            "peer_ip": self.client_address[0],
        }

    # -- routing -----------------------------------------------------------------
    def _dispatch(self) -> None:
        app = self.app
        try:
            url = urlsplit(self.path)
            path = url.path or "/"
            src = app.client_ip(self.client_address[0], self.headers.get("X-Forwarded-For"))
            test = app.is_test(self.headers.get("X-Decoy-Test"))

            if path == app.health_path:
                self._send(200, "ok", "text/plain")
                return

            body = self._read_body() if self.command in ("POST", "PUT", "PATCH") else b""
            detail = self._base_detail(body)

            m = HOOK_RE.match(path)
            if m and self.command == "POST":
                self._hook(m.group(1), body, src, detail, test)
                return

            m = STATIC_RE.match(path)
            if m:
                self._token(m.group(1), m.group(2) or "", src, detail, test)
                return

            norm = path.rstrip("/") or "/"
            if norm in app.routes:
                self._web_route(app.routes[norm], body, src, detail, test)
                return

            for prefix, decoy in app.api.items():
                if norm == prefix or norm.startswith(prefix + "/"):
                    self._api(decoy, url.query, src, detail, test)
                    return

            if app.portal and norm in ("/", "/login", "/index.html", "/admin"):
                self._portal(app.portal, norm, body, src, detail, test)
                return

            if app.log_unmatched:
                app.record(event="unmatched_request", decoy=None, severity="info", src_ip=src,
                           channel="http", detail=detail, test=test)
            self._send(404, pages.NOT_FOUND)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception:  # noqa: BLE001
            log.exception("error handling request")
            try:
                self._send(500, "<html><body><h1>500 Internal Server Error</h1></body></html>")
            except Exception:  # noqa: BLE001
                pass

    # -- handlers ----------------------------------------------------------------
    def _token(self, token: str, suffix: str, src: str, detail: dict[str, Any], test: bool) -> None:
        ref = self.app.token_table.get(token)
        if ref is None:
            if self.app.log_unmatched:
                self.app.record(event="unknown_token", decoy=None, severity="info", src_ip=src,
                                channel="http", detail=detail, test=test)
            self._send(404, pages.NOT_FOUND)
            return
        decoy = self.app.cfg.decoy(ref.decoy_id)
        detail.update({"token_purpose": ref.purpose, "suffix": suffix})
        self.app.record(event="decoy_hit", decoy=decoy, severity="high", src_ip=src,
                        channel="http_token", detail=detail, test=test)
        low = suffix.lower()
        if low.endswith(".gif"):
            self._send(200, pages.GIF_1X1, "image/gif")
        elif low.endswith((".png", ".jpg", ".jpeg")) or ref.purpose == "doc" or not suffix:
            self._send(200, pages.PNG_1X1, "image/png")
        else:
            self._send(404, pages.NOT_FOUND)

    def _web_route(self, decoy: Decoy, body: bytes, src: str, detail: dict[str, Any], test: bool) -> None:
        product = decoy.get("product_name", "Admin Console")
        style = decoy.get("style", "login")
        if style == "unauthorized":
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("basic "):
                detail["submitted_username"] = _basic_username(auth)
            self.app.record(event="decoy_hit", decoy=decoy, severity="high", src_ip=src,
                            channel="http_route", detail=detail, test=test)
            self._send(401, "<html><body><h1>401 Authorization Required</h1></body></html>",
                       headers={"WWW-Authenticate": f'Basic realm="{product}"'})
            return
        if self.command == "POST":
            detail.update(_login_fields(body))
            self.app.record(event="credential_submitted", decoy=decoy, severity="high", src_ip=src,
                            channel="http_route", detail=detail, test=test)
            time.sleep(random.uniform(0.8, 1.6))
            self._send(200, pages.login_page(product, self.path, error=True))
            return
        self.app.record(event="decoy_hit", decoy=decoy, severity="high", src_ip=src,
                        channel="http_route", detail=detail, test=test)
        self._send(200, pages.login_page(product, self.path))

    def _api(self, decoy: Decoy, query: str, src: str, detail: dict[str, Any], test: bool) -> None:
        params = parse_qs(query)
        try:
            page = max(1, int(params.get("page", ["1"])[0]))
        except ValueError:
            page = 1
        detail["page"] = page
        self.app.record(event="decoy_hit", decoy=decoy, severity="high", src_ip=src,
                        channel="http_api", detail=detail, test=test)
        if not decoy.get("tarpit", False):
            self._send(401, json.dumps({"error": "unauthorized", "message": "Missing or invalid token"}),
                       "application/json")
            return
        if not self.app.tarpit_acquire(src):
            self._send(429, json.dumps({"error": "rate_limited"}), "application/json",
                       headers={"Retry-After": "30"})
            return
        try:
            time.sleep(random.uniform(self.app.tarpit_min, self.app.tarpit_max))
            rng = random.Random(f"{decoy.id}:{page}")
            records = [synthetic.customer_record(rng, (page - 1) * 50 + i) for i in range(50)]
            base = decoy.get("path").rstrip("/")
            payload = {
                "page": page,
                "page_size": 50,
                "total_records": 4_718_200,
                "next": f"{base}?page={page + 1}",
                "data": records,
            }
            self._send(200, json.dumps(payload), "application/json")
        finally:
            self.app.tarpit_release(src)

    def _portal(self, decoy: Decoy, norm: str, body: bytes, src: str, detail: dict[str, Any], test: bool) -> None:
        product = decoy.get("product_name", "Web Portal")
        if self.command == "POST":
            detail.update(_login_fields(body))
            self.app.record(event="credential_submitted", decoy=decoy, severity="high", src_ip=src,
                            channel="honeypot", detail=detail, test=test)
            time.sleep(random.uniform(0.8, 1.6))
            self._send(200, pages.login_page(product, "/login", error=True))
            return
        # Page views on an internet-facing honeypot are mostly scanners: log locally, alert on login attempts.
        self.app.record(event="honeypot_view", decoy=decoy, severity="medium", src_ip=src,
                        channel="honeypot", detail=detail, test=test)
        self._send(200, pages.login_page(product, "/login"))

    def _hook(self, name: str, body: bytes, peer_src: str, detail: dict[str, Any], test: bool) -> None:
        app = self.app
        key = self.headers.get("X-Decoy-Key", "")
        decoy = app.hooks.get(name)
        if not app.hook_key or not decoy or not hmac.compare_digest(key, app.hook_key):
            self._send(404, pages.NOT_FOUND)
            return
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            payload = {}
        d = payload.get("detail", {}) if isinstance(payload, dict) else {}
        ident = d.get("userIdentity", {}) if isinstance(d, dict) else {}
        detail.update({
            "cloud_event": {
                "source": payload.get("source") if isinstance(payload, dict) else None,
                "event_name": d.get("eventName"),
                "event_source": d.get("eventSource"),
                "aws_region": d.get("awsRegion"),
                "error_code": d.get("errorCode"),
                "user_agent": d.get("userAgent"),
                "identity_arn": ident.get("arn"),
                "access_key_id": ident.get("accessKeyId"),
            }
        })
        src = d.get("sourceIPAddress") or peer_src
        app.record(event="credential_used", decoy=decoy, severity="critical", src_ip=str(src),
                   channel="cloud_hook", detail=detail, test=test)
        self._send(200, json.dumps({"ok": True}), "application/json")


def _login_fields(body: bytes) -> dict[str, Any]:
    """Keep the submitted username; never store the password, only its length."""
    try:
        fields = parse_qs(body.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        fields = {}
    user = (fields.get("username") or fields.get("user") or [""])[0][:128]
    pw = (fields.get("password") or fields.get("pass") or [""])[0]
    return {"submitted_username": user, "password_length": len(pw)}


def _basic_username(auth: str) -> str:
    try:
        raw = base64.b64decode(auth.split(" ", 1)[1]).decode("utf-8", "replace")
        return raw.split(":", 1)[0][:128]
    except Exception:  # noqa: BLE001
        return ""


def make_server(cfg: Config, dispatcher: Dispatcher | None = None,
                host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    app = BeaconApp(cfg, dispatcher)
    handler = type("ConfiguredBeaconHandler", (BeaconHandler,), {"app": app})
    server = ThreadingHTTPServer(
        (host or cfg.beacon.get("listen_host", "0.0.0.0"), int(port if port is not None else cfg.beacon.get("http_port", 8080))),
        handler,
    )
    server.daemon_threads = True
    server.app = app  # type: ignore[attr-defined]
    return server
