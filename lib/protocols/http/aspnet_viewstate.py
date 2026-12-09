#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ASP.NET Web Forms __VIEWSTATE HTTP primitives (generic mixin)."""

from __future__ import annotations

from typing import Callable, Optional, Sequence
from urllib.parse import urlparse

from core.framework.base_module import BaseModule


class AspNetViewState(BaseModule):
    """Mixin for scanners/exploits targeting unsigned or unsafe ViewState handling."""

    DEFAULT_ASPX_CANDIDATES: Sequence[str] = ("/Default.aspx",)
    CORRUPT_VIEWSTATE_PROBE_B64 = "AAAAwEPcorruptNotValidViewStateXYZ123=="

    @classmethod
    def viewstate_response_signature(cls, status_code: int, body: bytes | str) -> str:
        if isinstance(body, str):
            body = body.encode(errors="ignore")
        return f"{int(status_code)}:{len(body) // 256}"

    @classmethod
    def viewstate_responses_differ(
        cls,
        benign_code: int,
        benign_body: str,
        corrupt_code: int,
        corrupt_body: str,
    ) -> bool:
        """True when valid and corrupt unsigned blobs are not rejected identically."""
        if cls.viewstate_response_signature(benign_code, benign_body) != cls.viewstate_response_signature(
            corrupt_code, corrupt_body
        ):
            return True
        if benign_code == 200 and corrupt_code == 500:
            return True
        return False

    def post_viewstate(
        self,
        path: str,
        viewstate_b64: str,
        *,
        extra_fields: Optional[dict] = None,
        **kwargs,
    ):
        data = {"__VIEWSTATE": viewstate_b64}
        if extra_fields:
            data.update(extra_fields)
        return self.http_request(method="POST", path=path, data=data, **kwargs)

    def resolve_aspx_endpoint(
        self,
        forced_path: str = "",
        target_hint: str = "",
        candidates: Optional[Sequence[str]] = None,
    ) -> str:
        pool: list[str] = []
        if forced_path:
            pool.append(forced_path if forced_path.startswith("/") else f"/{forced_path}")
        if target_hint:
            parsed = urlparse(target_hint)
            p = parsed.path or ""
            if p.lower().endswith(".aspx"):
                pool.append(p)
        pool.extend(candidates or self.DEFAULT_ASPX_CANDIDATES)
        seen: set[str] = set()
        ordered = [c for c in pool if c and not (c in seen or seen.add(c))]  # type: ignore[func-returns-value]
        fallback = ordered[0]
        for path in ordered:
            resp = self.http_request(method="GET", path=path, allow_redirects=False)
            if resp and int(resp.status_code or 0) == 200:
                return path
        return fallback

    def probe_viewstate_mac(
        self,
        benign_b64: str,
        *,
        corrupt_b64: Optional[str] = None,
        forced_path: str = "",
        target_hint: str = "",
        candidates: Optional[Sequence[str]] = None,
        confirm_benign: Optional[Callable[[str], bool]] = None,
    ) -> tuple[bool, str, dict]:
        """Safe check: POST benign then corrupt ViewState; no gadget code runs."""
        path = self.resolve_aspx_endpoint(
            forced_path=forced_path,
            target_hint=target_hint,
            candidates=candidates,
        )
        corrupt = corrupt_b64 or self.CORRUPT_VIEWSTATE_PROBE_B64
        benign = self.post_viewstate(path, benign_b64)
        bad = self.post_viewstate(path, corrupt)
        if not benign or not bad:
            return False, path, {"reason": "no HTTP response"}
        b_code = int(benign.status_code or 0)
        c_code = int(bad.status_code or 0)
        b_body = benign.text or ""
        c_body = bad.text or ""
        detail = {
            "benign_code": b_code,
            "corrupt_code": c_code,
            "benign_sig": self.viewstate_response_signature(b_code, b_body),
            "corrupt_sig": self.viewstate_response_signature(c_code, c_body),
        }
        if confirm_benign is not None and not confirm_benign(b_body):
            return False, path, detail
        vuln = self.viewstate_responses_differ(b_code, b_body, c_code, c_body)
        return vuln, path, detail