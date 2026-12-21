#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP mixin for multi-path browser drive-by exploit pages."""

from __future__ import annotations

import time
from typing import Callable

from core.framework.option import OptInteger, OptString
from core.output_handler import print_status, print_success
from lib.protocols.http.http_server import Http_server


class Browser_driveby(Http_server):
    """
    Serve several GET routes for browser exploits (HTML, JS workers, etc.).

    Example::

        class Module(Exploit, Browser_driveby, Handler):
            def run(self):
                self.driveby_register_get("/exploit.html", html)
                self.driveby_start()
    """

    uripath = OptString("", "URI prefix for drive-by pages (e.g. /chrome)", False)
    driveby_wait = OptInteger(120, "Seconds to keep HTTP server alive waiting for victim", False)

    def __init__(self, framework=None):
        super().__init__(framework)
        self._driveby_routes: dict[str, tuple[str, bytes]] = {}
        self._driveby_hits: list[str] = []

    @staticmethod
    def driveby_normalize_path(path: str) -> str:
        if not path or path == "/":
            return "/"
        cleaned = path.split("?", 1)[0]
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        if len(cleaned) > 1:
            cleaned = cleaned.rstrip("/")
        return cleaned or "/"

    def driveby_uri_prefix(self) -> str:
        raw = str(self.uripath or "").strip()
        if not raw or raw == "/":
            return ""
        if not raw.startswith("/"):
            raw = f"/{raw}"
        return raw.rstrip("/")

    def driveby_join(self, suffix: str) -> str:
        suffix = suffix if suffix.startswith("/") else f"/{suffix}"
        prefix = self.driveby_uri_prefix()
        if not prefix:
            return suffix if suffix != "//" else "/"
        if suffix == "/":
            return f"{prefix}/"
        return f"{prefix}{suffix}"

    def driveby_clear_routes(self) -> None:
        self._driveby_routes.clear()

    def driveby_register_get(
        self,
        path: str,
        body: str | bytes,
        *,
        content_type: str = "text/html; charset=utf-8",
    ) -> None:
        key = self.driveby_normalize_path(path)
        payload = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        self._driveby_routes[key] = (content_type, payload)

    def driveby_public_host(self) -> str:
        lhost = getattr(self, "lhost", None)
        if hasattr(lhost, "value"):
            lhost = lhost.value
        host = str(lhost or "").strip()
        if host:
            return host
        srv = str(self.srvhost or "127.0.0.1").strip()
        if hasattr(srv, "value"):
            srv = srv.value
        if srv in ("0.0.0.0", "::", ""):
            return "127.0.0.1"
        return srv

    def driveby_public_port(self) -> int:
        port = getattr(self, "srvport", 8888)
        if hasattr(port, "value"):
            port = port.value
        return int(port or 8888)

    def driveby_public_url(self, path: str = "/") -> str:
        normalized = self.driveby_normalize_path(self.driveby_join(path))
        return f"http://{self.driveby_public_host()}:{self.driveby_public_port()}{normalized}"

    def _driveby_send(
        self,
        handler,
        status: int,
        content_type: str,
        body: bytes,
    ) -> None:
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(body)

    def driveby_start(self, *, background: bool = True):
        module = self

        def do_GET(handler):
            path = module.driveby_normalize_path(handler.path)
            client = handler.client_address[0] if handler.client_address else "unknown"
            print_status(f"Drive-by GET {path} from {client}")
            module._driveby_hits.append(path)
            entry = module._driveby_routes.get(path)
            if entry:
                ctype, body = entry
                module._driveby_send(handler, 200, ctype, body)
                return
            module._driveby_send(handler, 404, "text/plain; charset=utf-8", b"Not Found")

        if not self.srvhost or str(self.srvhost).strip() == "":
            self.srvhost = "0.0.0.0"
        return self.listen_http({"GET": do_GET}, forever=True, background=background)

    def driveby_wait_for_victim(
        self,
        *,
        timeout: int | None = None,
        session_predicate: Callable[[], bool] | None = None,
    ) -> bool:
        wait = int(timeout if timeout is not None else self.driveby_wait or 120)
        deadline = time.time() + max(wait, 1)
        while time.time() < deadline:
            if session_predicate and session_predicate():
                return True
            time.sleep(1)
        return False