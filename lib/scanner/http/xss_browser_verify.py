#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Optional headless browser confirmation for reflected XSS probes."""

from __future__ import annotations

from typing import Any, Dict, Optional, Set

from core.scanner.screenshot import playwright_available


def verify_xss_in_browser(
    url: str,
    *,
    extra_headers: Optional[Dict[str, str]] = None,
    timeout_ms: int = 12000,
) -> Dict[str, Any]:
    """
  Load ``url`` in headless Chromium and accept the first JS dialog.

  Returns a dict with ``status`` in:
  browser-confirmed | browser-failed | browser-unavailable
    """
    target = str(url or "").strip()
    if not target.startswith(("http://", "https://")):
        return {"status": "browser-failed", "error": "invalid URL"}

    if not playwright_available():
        return {"status": "browser-unavailable", "error": "playwright not installed"}

    dialogs: list[str] = []

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"status": "browser-unavailable", "error": str(exc)}

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                context = browser.new_context(ignore_https_errors=True)
                page = context.new_page()

                def _on_dialog(dialog):
                    try:
                        dialogs.append(str(dialog.message or ""))
                    finally:
                        dialog.accept()

                page.on("dialog", _on_dialog)
                page.goto(target, timeout=timeout_ms, wait_until="domcontentloaded")
                page.wait_for_timeout(min(2500, max(500, timeout_ms // 4)))
            finally:
                browser.close()
    except Exception as exc:
        return {"status": "browser-failed", "error": str(exc)[:500]}

    if dialogs:
        return {
            "status": "browser-confirmed",
            "dialog": dialogs[0][:200],
            "dialog_count": len(dialogs),
        }
    return {"status": "browser-failed"}


def verify_xss_with_headers(
    url: str,
    extra_headers: Dict[str, str],
    *,
    timeout_ms: int = 12000,
) -> Dict[str, Any]:
    """Navigate with custom headers (header-reflection PoCs)."""
    if not playwright_available():
        return {"status": "browser-unavailable", "error": "playwright not installed"}

    headers = {str(k): str(v) for k, v in (extra_headers or {}).items() if k and v is not None}
    target = str(url or "").strip()
    if not target.startswith(("http://", "https://")):
        return {"status": "browser-failed", "error": "invalid URL"}

    dialogs: list[str] = []

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"status": "browser-unavailable", "error": str(exc)}

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                context = browser.new_context(
                    ignore_https_errors=True,
                    extra_http_headers=headers,
                )
                page = context.new_page()

                def _on_dialog(dialog):
                    try:
                        dialogs.append(str(dialog.message or ""))
                    finally:
                        dialog.accept()

                page.on("dialog", _on_dialog)
                page.goto(target, timeout=timeout_ms, wait_until="domcontentloaded")
                page.wait_for_timeout(min(2500, max(500, timeout_ms // 4)))
            finally:
                browser.close()
    except Exception as exc:
        return {"status": "browser-failed", "error": str(exc)[:500]}

    if dialogs:
        return {
            "status": "browser-confirmed",
            "dialog": dialogs[0][:200],
            "dialog_count": len(dialogs),
        }
    return {"status": "browser-failed"}


def verify_xss_browser_hook(
    mixin: Any,
    url: str,
    *,
    extra_headers: Optional[Dict[str, str]] = None,
    timeout: float = 20.0,
    known_sessions: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Open the PoC URL, then wait for a new browser_server session (inject.js / xss.js).
    Requires ``browser_server`` running and a hook-oriented payload in the URL/header set.
    """
    server = mixin._get_browser_server() if hasattr(mixin, "_get_browser_server") else None
    if not server:
        return {"status": "hook-unavailable", "error": "browser_server not running"}

    known = set(known_sessions or (getattr(server, "sessions", {}) or {}).keys())
    if extra_headers:
        nav = verify_xss_with_headers(url, extra_headers, timeout_ms=int(timeout * 1000))
    else:
        nav = verify_xss_in_browser(url, timeout_ms=int(timeout * 1000))
    if nav.get("status") == "browser-unavailable":
        return {"status": "hook-unavailable", "error": nav.get("error")}

    sid = None
    if hasattr(mixin, "wait_for_browser_session"):
        sid = mixin.wait_for_browser_session(
            timeout=timeout,
            poll_interval=1.5,
            known_sessions=known,
        )
    if sid:
        return {"status": "hook-confirmed", "session_id": sid, "navigation": nav.get("status")}
    return {
        "status": "hook-failed",
        "navigation": nav.get("status"),
        "dialog": nav.get("dialog"),
    }