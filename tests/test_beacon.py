from __future__ import annotations

import json
import struct
import threading
import urllib.error
import urllib.request

import pytest

from decoykit import tokens
from decoykit.beacon import dns
from decoykit.beacon.server import make_server
from decoykit.events import Dispatcher

from .conftest import events


class RecordingSink:
    remote = True

    def __init__(self):
        self.sent = []

    def send(self, ev):
        self.sent.append(ev)


@pytest.fixture
def beacon(cfg, tmp_path):
    from decoykit.events import JsonlSink

    remote = RecordingSink()
    disp = Dispatcher([JsonlSink(str(tmp_path / "events.jsonl")), remote], suppress_seconds=300)
    srv = make_server(cfg, disp, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield base, srv.app, tmp_path / "events.jsonl", remote
    srv.shutdown()
    srv.server_close()


def req(url, method="GET", data=None, headers=None):
    r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def test_health_path_does_not_log(beacon):
    base, app, log, _ = beacon
    status, body, _ = req(base + app.health_path)
    assert status == 200 and body == b"ok"
    assert events(log) == []


def test_token_hit_records_and_serves_pixel(beacon, cfg):
    base, app, log, remote = beacon
    url = tokens.http_url(cfg, app.secret, "D07", "doc", "/logo.png").replace(cfg.public_base_url, base)
    status, body, headers = req(url, headers={"User-Agent": "Microsoft Office Word"})
    assert status == 200 and headers["Content-Type"] == "image/png" and body.startswith(b"\x89PNG")
    ev = events(log)[-1]
    assert ev["decoy_id"] == "D07" and ev["event"] == "decoy_hit" and ev["severity"] == "high"
    assert ev["detail"]["headers"]["User-Agent"] == "Microsoft Office Word"
    app.dispatcher.flush()
    assert remote.sent and remote.sent[-1]["decoy_id"] == "D07"


def test_unknown_token_and_random_path_are_info_only(beacon):
    base, _, log, remote = beacon
    assert req(base + "/static/" + "0" * 20 + "/x.png")[0] == 404
    assert req(base + "/wp-login.php")[0] == 404
    evs = events(log)
    assert [e["event"] for e in evs] == ["unknown_token", "unmatched_request"]
    assert all(e["decoy_id"] is None for e in evs)
    assert remote.sent == []


def test_login_route_never_stores_password(beacon):
    base, _, log, _ = beacon
    status, body, headers = req(base + "/admin-legacy")
    assert status == 200 and b"Legacy Admin Console" in body and headers["Server"] == "nginx"
    req(base + "/admin-legacy/login", "POST", b"username=admin&password=Sup3rSecret!",
        {"Content-Type": "application/x-www-form-urlencoded"})
    ev = events(log)[-1]
    assert ev["event"] == "credential_submitted"
    assert ev["detail"]["submitted_username"] == "admin" and ev["detail"]["password_length"] == 12
    assert "Sup3rSecret" not in log.read_text()


def test_api_tarpit_paginates_endlessly(beacon):
    base, _, log, _ = beacon
    status, body, _ = req(base + "/api/v1/internal/export?page=7")
    data = json.loads(body)
    assert status == 200 and data["page"] == 7 and data["next"].endswith("page=8") and len(data["data"]) == 50
    assert events(log)[-1]["detail"]["page"] == 7


def test_tarpit_limits_concurrency_per_ip(cfg):
    from decoykit.beacon.server import BeaconApp

    app = BeaconApp(cfg, Dispatcher([]))
    assert all(app.tarpit_acquire("203.0.113.5") for _ in range(app.tarpit_per_ip))
    assert not app.tarpit_acquire("203.0.113.5")
    assert app.tarpit_acquire("203.0.113.6")
    app.tarpit_release("203.0.113.5")
    assert app.tarpit_acquire("203.0.113.5")


def test_hook_requires_key(beacon):
    base, _, log, _ = beacon
    body = json.dumps({"detail": {"eventName": "ListBuckets", "sourceIPAddress": "198.51.100.7",
                                  "userIdentity": {"accessKeyId": "AKIAX"}}}).encode()
    assert req(base + "/hook/aws-honey-key", "POST", body, {"X-Decoy-Key": "wrong"})[0] == 404
    assert events(log) == []
    status, _, _ = req(base + "/hook/aws-honey-key", "POST", body, {"X-Decoy-Key": "unit-test-hook-key"})
    ev = events(log)[-1]
    assert status == 200 and ev["event"] == "credential_used" and ev["severity"] == "critical"
    assert ev["src_ip"] == "198.51.100.7" and ev["decoy_id"] == "D02"
    assert ev["detail"]["cloud_event"]["event_name"] == "ListBuckets"


def test_test_marker_is_flagged(beacon):
    base, _, log, _ = beacon
    req(base + "/admin-legacy", headers={"X-Decoy-Test": "unit-test-marker"})
    req(base + "/admin-legacy", headers={"X-Decoy-Test": "guess"})
    a, b = events(log)[-2:]
    assert a["test"] is True and b["test"] is False


def test_forwarded_for_trusted_only_from_proxies(cfg):
    from decoykit.beacon.server import BeaconApp

    app = BeaconApp(cfg, Dispatcher([]))
    assert app.client_ip("127.0.0.1", "198.51.100.9, 127.0.0.1") == "198.51.100.9"
    assert app.client_ip("203.0.113.1", "198.51.100.9") == "203.0.113.1"  # untrusted peer cannot spoof
    assert app.client_ip("127.0.0.1", None) == "127.0.0.1"


def test_remote_alerts_are_suppressed_per_decoy_and_source():
    remote = RecordingSink()
    disp = Dispatcher([remote], suppress_seconds=300)
    for _ in range(5):
        disp.emit({"decoy_id": "D11", "src_ip": "198.51.100.1", "test": False})
    disp.emit({"decoy_id": "D11", "src_ip": "198.51.100.2", "test": False})
    disp.flush()
    assert len(remote.sent) == 2


def test_dns_query_for_token_answers_and_records(cfg, tmp_path):
    from decoykit.beacon.server import BeaconApp
    from decoykit.events import JsonlSink

    app = BeaconApp(cfg, Dispatcher([JsonlSink(str(tmp_path / "dns.jsonl"))]))
    name = tokens.dns_name(cfg, app.secret, "D09", label="db-replica-01")
    q = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)
    parsed = dns.parse_query(q)
    assert parsed and parsed[2] == name

    sent = []

    class FakeSock:
        def sendto(self, data, addr):
            sent.append(data)

    handler = type("H", (dns._DnsHandler,), {"app": app, "zone": "t.example.com", "answer_ip": "127.0.0.1"})
    h = object.__new__(handler)
    h.request, h.client_address = (q, FakeSock()), ("192.0.2.53", 5353)
    h.handle()
    flags, ancount = struct.unpack("!H", sent[0][2:4])[0], struct.unpack("!H", sent[0][6:8])[0]
    assert flags & 0xF == 0 and ancount == 1
    ev = events(tmp_path / "dns.jsonl")[-1]
    assert ev["decoy_id"] == "D09" and ev["channel"] == "dns" and ev["detail"]["resolver_ip"] == "192.0.2.53"
