"""Beacon service: receives every decoy touch and turns it into an event."""

from __future__ import annotations

import logging
import signal
import threading

from ..config import Config
from .server import make_server

log = logging.getLogger("decoykit.beacon")


def serve(cfg: Config) -> None:
    server = make_server(cfg)
    app = server.app  # type: ignore[attr-defined]
    dns_server = None
    if cfg.dns.get("enabled"):
        from .dns import start_dns

        dns_server = start_dns(app)

    stop = threading.Event()

    def _shutdown(*_: object) -> None:
        if not stop.is_set():
            stop.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    host, port = server.server_address[:2]
    log.info("beacon listening on http://%s:%s with %d decoys, %d tokens",
             host, port, len(cfg.decoys), len(app.token_table))
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        if dns_server:
            dns_server.shutdown()
            dns_server.server_close()
        app.dispatcher.flush()
        log.info("beacon stopped")
