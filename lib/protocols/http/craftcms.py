#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Craft CMS generic HTTP helpers (paths, fingerprint, GraphQL POST)."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from core.framework.base_module import BaseModule


class Craftcms(BaseModule):
    """Craft CMS utilities without CVE-specific gadget logic."""

    def craft_base_path_value(self) -> str:
        base = "/"
        for attr in ("craft_base_path", "base_path", "path"):
            opt = getattr(self, attr, None)
            if opt is None:
                continue
            val = opt.value if hasattr(opt, "value") else opt
            if val is not None and str(val).strip():
                base = str(val).strip()
                break
        if not base.startswith("/"):
            base = "/" + base
        return base.rstrip("/") or ""

    def craft_join_path(self, suffix: str) -> str:
        base = self.craft_base_path_value()
        suf = str(suffix or "")
        if not suf.startswith("/"):
            suf = "/" + suf
        return f"{base}{suf}" if base else suf

    def craft_timeout(self) -> float:
        t = getattr(self, "timeout", 30)
        if hasattr(t, "value"):
            t = t.value
        try:
            return max(float(t or 30), 5.0)
        except Exception:
            return 30.0

    @staticmethod
    def craft_version_tuple(version: str) -> Tuple[int, int, int]:
        parts: List[int] = []
        for part in str(version or "").split("."):
            try:
                parts.append(int(part))
            except Exception:
                parts.append(0)
        while len(parts) < 3:
            parts.append(0)
        return tuple(parts[:3])

    @classmethod
    def craft_version_at_most(
        cls, version: str, maximum: Tuple[int, int, int]
    ) -> bool:
        vt = cls.craft_version_tuple(version)
        return vt <= maximum

    def craft_fingerprint(self) -> Dict[str, Any]:
        resp = self.http_request(
            method="GET",
            path=self.craft_join_path("/"),
            allow_redirects=True,
            timeout=self.craft_timeout(),
        )
        info: Dict[str, Any] = {
            "status": int(getattr(resp, "status_code", 0) or 0) if resp else 0,
            "server": resp.headers.get("Server", "?") if resp else "?",
            "powered": resp.headers.get("X-Powered-By", "?") if resp else "?",
            "version": None,
        }
        html = (resp.text or "") if resp else ""
        for rx in (
            r"Craft\s*CMS\s*([\d.]+)",
            r'generator["\'\s]*content\s*=["\']\s*Craft\s*CMS\s*([\d.]+)',
        ):
            match = re.search(rx, html, re.I)
            if match:
                info["version"] = match.group(1)
                break
        info["craft"] = any(
            marker in html.lower()
            for marker in ("craft cms", "craftsessionid", "craft-cp", "craft_csrf")
        )
        return info

    def craft_graphql_path(self, default: str = "/actions/graphql/api") -> str:
        opt = getattr(self, "graphql_path", default)
        path = opt.value if hasattr(opt, "value") else opt
        raw = str(path or default).strip() or default
        return self.craft_join_path(raw)

    def craft_bearer_token(self, option_name: str = "graphql_token") -> str:
        opt = getattr(self, option_name, "")
        if opt is None:
            return ""
        return str(opt.value if hasattr(opt, "value") else opt or "").strip()

    def craft_graphql_post(
        self,
        query: str,
        variables: Optional[dict] = None,
        path: Optional[str] = None,
        token: Optional[str] = None,
        extra_headers: Optional[dict] = None,
    ) -> Tuple[int, str, float, Any]:
        endpoint = path or self.craft_graphql_path()
        bearer = token if token is not None else self.craft_bearer_token()
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        if extra_headers:
            headers.update(extra_headers)
        body = json.dumps({"query": query, "variables": variables or {}})
        start = time.monotonic()
        resp = self.http_request(
            method="POST",
            path=endpoint,
            headers=headers,
            data=body,
            allow_redirects=False,
            timeout=self.craft_timeout(),
        )
        elapsed = time.monotonic() - start
        if not resp:
            return 0, "", elapsed, None
        code = int(resp.status_code or 0)
        text = resp.text or ""
        try:
            parsed = resp.json()
        except Exception:
            parsed = None
        return code, text, elapsed, parsed