#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Browser sessions: ``class Module(Post, BrowserSessionMixin)``."""

from __future__ import annotations

from lib.post.browser.hook_mixin import BrowserHookMixin


class BrowserSessionMixin(BrowserHookMixin):
    """KittyBrowser hook bridge + fingerprint/JS helpers (use with :class:`Post`)."""

    def browser_check(self) -> bool:
        return self._browser_session_ok()

    def _browser_sid(self) -> str:
        if hasattr(self, "_session_id_value"):
            return self._session_id_value()
        sid = getattr(self, "session_id", "")
        return str(sid.value if hasattr(sid, "value") else sid or "").strip()

    # Aliases aligned with post/browser naming
    def browser_js_eval(self, javascript_code: str, *, timeout: float = 12.0):
        return self.send_js_and_wait_for_response(javascript_code, timeout=timeout)

    def browser_send_js(self, javascript_code: str) -> bool:
        return bool(self.send_js(javascript_code))

    def browser_session_record(self):
        if not self._ensure_browser_server():
            return None
        sid = self._browser_sid()
        if not sid:
            return None
        return self.browser_server.get_session(sid)

    def browser_session_info(self):
        rec = self.browser_session_record()
        if not rec:
            return {}
        fp = getattr(rec, "fingerprint", None) or {}
        props = fp.get("properties") if isinstance(fp, dict) else {}
        return {
            "session_id": getattr(rec, "session_id", ""),
            "user_agent": (props or {}).get("userAgent", ""),
            "platform": (props or {}).get("platform", ""),
            "language": (props or {}).get("language", ""),
            "url_hint": (props or {}).get("url", ""),
        }

    def _browser_session_ok(self) -> bool:
        sid = self._browser_sid()
        if not sid:
            from core.output_handler import print_error

            print_error("Session ID not set (use sessions -i <browser_id>)")
            return False
        if not self._ensure_browser_server():
            from core.output_handler import print_error

            print_error("Browser server not available — start with: browser_server start")
            return False
        session = self.browser_server.get_session(sid)
        if not session:
            from core.output_handler import print_error

            print_error(f"Browser session {sid[:8]}... not found")
            return False
        return True