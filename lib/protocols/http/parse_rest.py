#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Parse Server REST API client (mount discovery, cloud functions, user API)."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.framework.base_module import BaseModule


class Parse_rest(BaseModule):
    """Minimal Parse Server HTTP client; requires Http_client on the same module."""

    DEFAULT_MOUNT_CANDIDATES = ("/parse", "/app", "/api/app")

    def parse_application_id(self) -> str:
        opt = getattr(self, "parse_application_id", "parse")
        return str(opt.value if hasattr(opt, "value") else opt or "parse").strip() or "parse"

    def _path_option(self) -> str:
        path = getattr(self, "path", "/")
        if hasattr(path, "value"):
            path = path.value
        path = str(path or "/").strip()
        if not path.startswith("/"):
            path = "/" + path
        return path.rstrip("/") or ""

    def parse_mount_prefixes(
        self, extra_candidates: Optional[List[str]] = None
    ) -> List[str]:
        base = self._path_option()
        seen: List[str] = []
        candidates: List[str] = []
        if extra_candidates:
            candidates.extend(extra_candidates)
        if base.endswith("/parse") or base.endswith("/app"):
            candidates.append(base)
        elif base and base != "/":
            for suffix in ("/parse", "/app"):
                candidates.append(f"{base}{suffix}")
            candidates.append(base)
        for mount in self.DEFAULT_MOUNT_CANDIDATES:
            candidates.append(mount)
        for item in candidates:
            norm = item if item.startswith("/") else f"/{item}"
            norm = norm.rstrip("/") or "/parse"
            if norm not in seen:
                seen.append(norm)
        return seen

    def parse_headers(self, session_token: Optional[str] = None) -> Dict[str, str]:
        headers = {
            "X-Parse-Application-Id": self.parse_application_id(),
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if session_token:
            headers["X-Parse-Session-Token"] = session_token
        return headers

    @staticmethod
    def parse_cloud_function_session(data: Any) -> Optional[dict]:
        if isinstance(data, dict) and isinstance(data.get("result"), dict):
            res = data["result"]
            if res.get("sessionToken"):
                return res
        return None

    def parse_request(
        self,
        mount_prefix: str,
        subpath: str,
        method: str = "GET",
        body: Optional[dict] = None,
        session_token: Optional[str] = None,
        timeout: int = 20,
    ) -> Tuple[int, Any, str]:
        prefix = mount_prefix.rstrip("/")
        path = f"{prefix}{subpath}" if subpath.startswith("/") else f"{prefix}/{subpath}"
        payload = json.dumps(body) if body is not None else None
        resp = self.http_request(
            method=method,
            path=path,
            headers=self.parse_headers(session_token),
            data=payload,
            timeout=timeout,
            allow_redirects=False,
        )
        if not resp:
            return 0, None, ""
        code = int(resp.status_code or 0)
        text = resp.text or ""
        try:
            parsed = resp.json()
        except Exception:
            parsed = None
        return code, parsed, text

    def parse_cloud_function(
        self,
        mount_prefix: str,
        name: str,
        params: Optional[dict] = None,
    ) -> Tuple[int, Any, str]:
        return self.parse_request(
            mount_prefix,
            f"/functions/{name}",
            method="POST",
            body=params or {},
        )

    def parse_discover_json_mount(
        self,
        probe: Callable[[str], Tuple[int, Any, str]],
    ) -> Tuple[Optional[str], List[str]]:
        """Run probe(prefix) until it returns a dict JSON body; returns (prefix, errors)."""
        errors: List[str] = []
        for prefix in self.parse_mount_prefixes():
            try:
                code, data, _text = probe(prefix)
            except Exception as exc:
                errors.append(f"{prefix}: {exc}")
                continue
            if isinstance(data, dict):
                return prefix, errors
            errors.append(f"{prefix}: HTTP {code}, not JSON API")
        return None, errors

    def parse_users_me(
        self, mount_prefix: str, session_token: str
    ) -> Tuple[int, Any, str]:
        return self.parse_request(
            mount_prefix, "/users/me", session_token=session_token
        )

    def parse_class_query(
        self,
        mount_prefix: str,
        class_name: str,
        session_token: str,
        limit: int = 5,
    ) -> Tuple[int, Any, str]:
        path = f"/classes/{class_name}?limit={int(limit)}"
        return self.parse_request(
            mount_prefix, path, session_token=session_token
        )

    def parse_update_user(
        self,
        mount_prefix: str,
        user_id: str,
        fields: dict,
        session_token: str,
    ) -> Tuple[int, Any, str]:
        return self.parse_request(
            mount_prefix,
            f"/users/{user_id}",
            method="PUT",
            body=fields,
            session_token=session_token,
        )