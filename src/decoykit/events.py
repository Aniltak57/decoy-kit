"""Decoy events and the sinks that deliver them.

Every event is written to the local JSONL log. Remote sinks (syslog, Splunk
HEC, webhook) receive alert-worthy events, at most one per (decoy, source)
within the suppression window, from a background worker so a slow SIEM can
never stall the beacon.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import socket
import ssl
import threading
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__

log = logging.getLogger("decoykit.events")

SEVERITY_SYSLOG = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
FACILITY_LOCAL4 = 20


def make_event(
    *,
    event: str,
    decoy_id: str | None,
    decoy_type: str | None,
    severity: str,
    src_ip: str,
    channel: str,
    detail: dict[str, Any] | None = None,
    test: bool = False,
    org: str = "",
) -> dict[str, Any]:
    return {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "event": event,
        "decoy_id": decoy_id,
        "decoy_type": decoy_type,
        "severity": severity,
        "src_ip": src_ip,
        "channel": channel,
        "test": test,
        "organisation": org,
        "detail": detail or {},
        "kit": "decoy-kit",
        "kit_version": __version__,
    }


# --------------------------------------------------------------------------- sinks


class JsonlSink:
    remote = False

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def send(self, ev: dict[str, Any]) -> None:
        line = json.dumps(ev, separators=(",", ":"), sort_keys=True)
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


class SyslogSink:
    remote = True

    def __init__(self, host: str, port: int = 514, protocol: str = "udp") -> None:
        self.addr = (host, int(port))
        self.protocol = protocol.lower()
        self.hostname = socket.gethostname()

    def _frame(self, ev: dict[str, Any]) -> bytes:
        pri = FACILITY_LOCAL4 * 8 + SEVERITY_SYSLOG.get(ev.get("severity", "high"), 3)
        msg = json.dumps(ev, separators=(",", ":"), sort_keys=True)
        line = f"<{pri}>1 {ev['ts']} {self.hostname} decoykit - decoy_hit - {msg}"
        return line.encode()

    def send(self, ev: dict[str, Any]) -> None:
        data = self._frame(ev)
        if self.protocol == "tcp":
            with socket.create_connection(self.addr, timeout=5) as s:
                s.sendall(data + b"\n")
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(data, self.addr)


class _HttpSink:
    remote = True

    def __init__(self, url: str, verify_tls: bool = True) -> None:
        self.url = url
        self.ctx = ssl.create_default_context()
        if not verify_tls:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def _post(self, body: dict[str, Any], headers: dict[str, str]) -> None:
        data = json.dumps(body).encode()
        req = urllib.request.Request(self.url, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        for k, v in headers.items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=10, context=self.ctx) as resp:  # noqa: S310
            resp.read()


class SplunkHecSink(_HttpSink):
    def __init__(self, url: str, token: str, index: str | None = None, verify_tls: bool = True) -> None:
        super().__init__(url, verify_tls)
        self.token = token
        self.index = index

    def send(self, ev: dict[str, Any]) -> None:
        body: dict[str, Any] = {
            "time": time.time(),
            "host": socket.gethostname(),
            "source": "decoykit",
            "sourcetype": "decoykit:event",
            "event": ev,
        }
        if self.index:
            body["index"] = self.index
        self._post(body, {"Authorization": f"Splunk {self.token}"})


class WebhookSink(_HttpSink):
    def __init__(self, url: str, header_name: str | None, header_value: str | None, verify_tls: bool = True) -> None:
        super().__init__(url, verify_tls)
        self.headers = {header_name: header_value} if header_name and header_value else {}

    def send(self, ev: dict[str, Any]) -> None:
        self._post(ev, self.headers)


def build_sinks(sink_cfgs: list[dict[str, Any]]) -> list[Any]:
    sinks: list[Any] = []
    for s in sink_cfgs:
        t = s.get("type")
        if t == "jsonl":
            sinks.append(JsonlSink(s.get("path", "./var/events.jsonl")))
        elif t == "syslog":
            sinks.append(SyslogSink(s["host"], s.get("port", 514), s.get("protocol", "udp")))
        elif t == "splunk_hec":
            token = os.environ.get(s.get("token_env", "SPLUNK_HEC_TOKEN"), "")
            if not token:
                log.warning("splunk_hec sink skipped: env %s is empty", s.get("token_env"))
                continue
            sinks.append(SplunkHecSink(s["url"], token, s.get("index"), bool(s.get("verify_tls", True))))
        elif t == "webhook":
            value = os.environ.get(s.get("header_value_env", ""), "") if s.get("header_value_env") else None
            sinks.append(WebhookSink(s["url"], s.get("header_name"), value, bool(s.get("verify_tls", True))))
    return sinks


# ---------------------------------------------------------------------- dispatcher


class Dispatcher:
    """Fan events out to sinks with suppression for remote sinks."""

    def __init__(self, sinks: list[Any], suppress_seconds: int = 300, queue_size: int = 10000) -> None:
        self.local = [s for s in sinks if not getattr(s, "remote", False)]
        self.remote = [s for s in sinks if getattr(s, "remote", False)]
        self.suppress_seconds = suppress_seconds
        self._last: dict[tuple[str, str], float] = {}
        self._suppressed: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()
        self._q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=queue_size)
        self._worker: threading.Thread | None = None
        if self.remote:
            self._worker = threading.Thread(target=self._run, name="decoykit-sinks", daemon=True)
            self._worker.start()

    def emit(self, ev: dict[str, Any], alert: bool = True) -> None:
        for s in self.local:
            try:
                s.send(ev)
            except Exception:  # noqa: BLE001 - a sink failure must never crash the beacon
                log.exception("local sink failed")
        if not alert or not self.remote:
            return
        key = (str(ev.get("decoy_id")), str(ev.get("src_ip")))
        now = time.monotonic()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self.suppress_seconds and not ev.get("test"):
                self._suppressed[key] = self._suppressed.get(key, 0) + 1
                return
            self._last[key] = now
            ev = dict(ev)
            ev["suppressed_since_last"] = self._suppressed.pop(key, 0)
        try:
            self._q.put_nowait(ev)
        except queue.Full:
            log.error("sink queue full; dropping remote delivery for %s", key)

    def _run(self) -> None:
        while True:
            ev = self._q.get()
            if ev is None:
                return
            for s in self.remote:
                for attempt in range(3):
                    try:
                        s.send(ev)
                        break
                    except Exception as exc:  # noqa: BLE001
                        log.warning("sink %s failed (attempt %d): %s", type(s).__name__, attempt + 1, exc)
                        time.sleep(2**attempt)

    def flush(self, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while not self._q.empty() and time.monotonic() < deadline:
            time.sleep(0.05)
