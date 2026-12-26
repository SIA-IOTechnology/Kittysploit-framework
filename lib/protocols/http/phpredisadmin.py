#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""phpRedisAdmin panel and export.php helpers (inherit with Http_client)."""

from __future__ import annotations

import base64
from typing import Dict, List, Tuple

from core.framework.base_module import BaseModule


class Phpredisadmin(BaseModule):
    """``class Module(Scanner, Http_client, Phpredisadmin):``"""

    PANEL_MARKERS = (
        "phpRedisAdmin",
        "phpredisadmin",
        "overview.php",
        "login.php",
    )

    PANEL_PROBE_PATHS = ("/", "/login.php", "/overview.php")

    DEFAULT_EXPORT_PATHS = (
        "/export.php",
        "/phpredisadmin/export.php",
        "/phpRedisAdmin/export.php",
    )

    @classmethod
    def php_addslashes(cls, value: str) -> str:
        """PHP addslashes(): escapes \\ ' \" NUL — does not escape LF/CR."""
        return (
            value.replace("\\", "\\\\")
            .replace("'", "\\'")
            .replace('"', '\\"')
            .replace("\x00", "\\0")
        )

    @classmethod
    def simulate_export(cls, entries: Dict[str, str]) -> str:
        """Build backup.redis text like export.php output (quoted SET lines)."""
        lines = [
            f'SET {key} "{cls.php_addslashes(val)}"' for key, val in entries.items()
        ]
        return "\n".join(lines) + "\n"

    @classmethod
    def replay_commands(cls, export_text: str) -> List[str]:
        return [line for line in (export_text or "").split("\n") if line.strip()]

    @classmethod
    def export_splits_commands(cls, export_text: str) -> bool:
        return len(cls.replay_commands(export_text)) > 1

    @classmethod
    def export_has_quoted_newline(cls, body: str) -> bool:
        in_quote = False
        for ch in body or "":
            if ch == '"':
                in_quote = not in_quote
            elif ch == "\n" and in_quote:
                return True
        return False

    def phpredisadmin_export_paths(self, custom_path: str = "") -> List[str]:
        custom = str(custom_path or "").strip()
        if not custom and hasattr(self, "export_path"):
            opt = getattr(self, "export_path", "")
            if hasattr(opt, "value"):
                custom = str(opt.value or "").strip()
            else:
                custom = str(opt or "").strip()
        if custom:
            return [custom if custom.startswith("/") else f"/{custom}"]
        return list(self.DEFAULT_EXPORT_PATHS)

    def phpredisadmin_panel_detect(self) -> Tuple[bool, str]:
        if not hasattr(self, "http_request"):
            raise AttributeError("Phpredisadmin panel detect requires Http_client")
        for path in self.PANEL_PROBE_PATHS:
            resp = self.http_request("GET", path, allow_redirects=False)
            if not resp or int(resp.status_code or 0) not in (200, 302, 401):
                continue
            body = resp.text or ""
            if any(marker in body for marker in self.PANEL_MARKERS):
                return True, path
        return False, ""

    def phpredisadmin_fetch_export(
        self,
        path: str,
        *,
        basic_auth: str = "",
        cookie: str = "",
        timeout: int | None = None,
    ) -> Tuple[int, str]:
        if not hasattr(self, "http_request"):
            raise AttributeError("Phpredisadmin export fetch requires Http_client")
        headers: Dict[str, str] = {}
        auth = str(basic_auth or "").strip()
        if not auth and hasattr(self, "http_auth"):
            opt = getattr(self, "http_auth", "")
            auth = str(opt.value if hasattr(opt, "value") else opt or "").strip()
        if auth:
            token = base64.b64encode(auth.encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        ck = str(cookie or "").strip()
        if not ck and hasattr(self, "http_cookie"):
            opt = getattr(self, "http_cookie", "")
            ck = str(opt.value if hasattr(opt, "value") else opt or "").strip()
        if ck:
            headers["Cookie"] = ck
        if timeout is None:
            timeout = int(getattr(self, "timeout", 15) or 15)
            if hasattr(timeout, "value"):
                timeout = int(timeout.value or 15)
        resp = self.http_request(
            "GET",
            path,
            headers=headers,
            allow_redirects=False,
            timeout=timeout,
        )
        if not resp:
            return 0, ""
        return int(resp.status_code or 0), resp.text or ""