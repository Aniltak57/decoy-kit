"""Minimal authoritative DNS listener for DNS tokens.

Delegate a zone (for example t.example.com) to the beacon host with an NS
record. Any lookup of <label>.<token>.<zone> raises an event. DNS tokens fire
even from hosts with no web egress, because lookups travel through resolvers.
The source address seen here is the resolver, not the attacker's host.
"""

from __future__ import annotations

import logging
import socket
import socketserver
import struct
import threading
from typing import Any

from .. import tokens
from .server import BeaconApp

log = logging.getLogger("decoykit.dns")

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}


def parse_query(data: bytes) -> tuple[int, int, str, int, int] | None:
    """Return (id, flags, qname, qtype, end_offset) or None if malformed."""
    if len(data) < 12:
        return None
    qid, flags, qdcount = struct.unpack("!HHH", data[:6])
    if qdcount < 1:
        return None
    labels: list[str] = []
    off = 12
    while True:
        if off >= len(data):
            return None
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0:  # compression pointers are not expected in a question
            return None
        off += 1
        if off + ln > len(data):
            return None
        labels.append(data[off:off + ln].decode("ascii", "replace").lower())
        off += ln
    if off + 4 > len(data):
        return None
    qtype, _qclass = struct.unpack("!HH", data[off:off + 4])
    return qid, flags, ".".join(labels), qtype, off + 4


def build_response(data: bytes, qid: int, flags: int, end: int, rcode: int,
                   answer_ip: str | None = None) -> bytes:
    rd = flags & 0x0100
    resp_flags = 0x8000 | 0x0400 | rd | (rcode & 0xF)  # QR, AA, RD copied, RCODE
    ancount = 1 if answer_ip else 0
    header = struct.pack("!HHHHHH", qid, resp_flags, 1, ancount, 0, 0)
    question = data[12:end]
    answer = b""
    if answer_ip:
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 0, 4) + socket.inet_aton(answer_ip)
    return header + question + answer


class _DnsHandler(socketserver.BaseRequestHandler):
    app: BeaconApp
    zone: str
    answer_ip: str

    def handle(self) -> None:
        data, sock = self.request
        parsed = parse_query(data)
        if parsed is None:
            return
        qid, flags, qname, qtype, end = parsed
        zone = self.zone
        if not (qname == zone or qname.endswith("." + zone)):
            sock.sendto(build_response(data, qid, flags, end, rcode=5), self.client_address)  # REFUSED
            return
        sub = qname[: -len(zone)].rstrip(".")
        ref = None
        for label in sub.split("."):
            if tokens.TOKEN_RE.match(label):
                ref = self.app.token_table.get(label)
                if ref:
                    break
        if ref is not None:
            decoy = self.app.cfg.decoy(ref.decoy_id)
            detail: dict[str, Any] = {
                "qname": qname,
                "qtype": QTYPES.get(qtype, str(qtype)),
                "resolver_ip": self.client_address[0],
                "token_purpose": ref.purpose,
                "note": "src_ip is the resolver that asked, not necessarily the host that looked the name up",
            }
            self.app.record(event="decoy_hit", decoy=decoy, severity="high", src_ip=self.client_address[0],
                            channel="dns", detail=detail, test=False)
        answer = self.answer_ip if (ref is not None and qtype in (1, 255)) else None
        sock.sendto(build_response(data, qid, flags, end, rcode=0, answer_ip=answer), self.client_address)


class _ThreadingUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_dns(app: BeaconApp) -> _ThreadingUDPServer:
    dns_cfg = app.cfg.dns
    handler = type(
        "ConfiguredDnsHandler",
        (_DnsHandler,),
        {"app": app, "zone": str(dns_cfg["zone"]).lower().strip("."), "answer_ip": str(dns_cfg.get("answer_ip", "127.0.0.1"))},
    )
    server = _ThreadingUDPServer((dns_cfg.get("listen_host", "0.0.0.0"), int(dns_cfg.get("listen_port", 5353))), handler)
    t = threading.Thread(target=server.serve_forever, name="decoykit-dns", daemon=True)
    t.start()
    log.info("DNS token listener on %s:%s for zone %s", *server.server_address, dns_cfg["zone"])
    return server
