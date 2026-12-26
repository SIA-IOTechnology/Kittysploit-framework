#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Playwright-backed operator browser (headed lab profile)."""

from __future__ import annotations

import queue
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.scanner.screenshot import playwright_available


class BrowserLabRuntime:
    """Single lab browser per framework instance (daemon thread + command queue)."""

    def __init__(self) -> None:
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._queue: queue.Queue = queue.Queue()
        self._ready = threading.Event()
        self._error: Optional[str] = None
        self.profile_dir: Optional[Path] = None
        self.proxy_url: Optional[str] = None
        self.current_url: Optional[str] = None
        self.started_at: Optional[float] = None

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and self._ready.is_set())

    def start(
        self,
        *,
        profile_dir: Path,
        url: str = "",
        proxy_url: Optional[str] = None,
        storage_state: Optional[Dict[str, Any]] = None,
        headless: bool = False,
    ) -> bool:
        from core.output_handler import print_error

        if not playwright_available():
            print_error(
                "Playwright is not available. Install: pip install playwright "
                "&& playwright install chromium"
            )
            return False

        if self.is_running():
            if url:
                return self.navigate(url)
            return True

        self.profile_dir = profile_dir
        self.proxy_url = proxy_url
        self._stop.clear()
        self._ready.clear()
        self._error = None

        self._thread = threading.Thread(
            target=self._worker,
            kwargs={
                "profile_dir": profile_dir,
                "url": url,
                "proxy_url": proxy_url,
                "storage_state": storage_state,
                "headless": headless,
            },
            name="kittybrowser-lab",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=60):
            print_error(self._error or "Lab browser failed to start (timeout)")
            return False
        if self._error:
            print_error(self._error)
            return False
        self.started_at = time.time()
        return True

    def stop(self, timeout: float = 15.0) -> bool:
        if not self._thread:
            return True
        self._stop.set()
        self._queue.put(("STOP", None))
        self._thread.join(timeout=timeout)
        self._thread = None
        self._ready.clear()
        self.started_at = None
        return True

    def navigate(self, url: str) -> bool:
        if not self.is_running():
            return False
        reply: queue.Queue = queue.Queue()
        self._queue.put(("GOTO", (url, reply)))
        try:
            ok, err = reply.get(timeout=60)
            if err:
                from core.output_handler import print_warning

                print_warning(f"Navigation issue: {err}")
            return bool(ok)
        except queue.Empty:
            return False

    def replay_urls(self, urls: List[str], *, pause: float = 0.35) -> int:
        count = 0
        for target in urls:
            if not target:
                continue
            if self.navigate(target):
                count += 1
            time.sleep(max(0.0, pause))
        return count

    def export_storage_state(self) -> Optional[Dict[str, Any]]:
        if not self.is_running():
            return None
        reply: queue.Queue = queue.Queue()
        self._queue.put(("STORAGE", reply))
        try:
            return reply.get(timeout=30)
        except queue.Empty:
            return None

    def _worker(
        self,
        *,
        profile_dir: Path,
        url: str,
        proxy_url: Optional[str],
        storage_state: Optional[Dict[str, Any]],
        headless: bool,
    ) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except Exception as exc:
            self._error = str(exc)
            self._ready.set()
            return

        profile_dir.mkdir(parents=True, exist_ok=True)
        context = None
        page = None

        try:
            with sync_playwright() as playwright:
                launch_kwargs: Dict[str, Any] = {
                    "user_data_dir": str(profile_dir),
                    "headless": headless,
                    "ignore_https_errors": True,
                    "viewport": {"width": 1440, "height": 900},
                }
                if proxy_url:
                    launch_kwargs["proxy"] = {"server": proxy_url}

                context = playwright.chromium.launch_persistent_context(**launch_kwargs)
                if storage_state:
                    try:
                        context.add_cookies(storage_state.get("cookies") or [])
                    except Exception:
                        pass

                if context.pages:
                    page = context.pages[0]
                else:
                    page = context.new_page()

                self._ready.set()

                if url:
                    try:
                        page.goto(url, wait_until="domcontentloaded", timeout=60000)
                        self.current_url = page.url
                    except Exception as exc:
                        self._error = str(exc)

                while not self._stop.is_set():
                    try:
                        cmd, payload = self._queue.get(timeout=0.25)
                    except queue.Empty:
                        continue

                    if cmd == "STOP":
                        break
                    if cmd == "GOTO" and page:
                        target, reply = payload
                        try:
                            page.goto(target, wait_until="domcontentloaded", timeout=60000)
                            self.current_url = page.url
                            reply.put((True, None))
                        except Exception as exc:
                            reply.put((False, str(exc)))
                    elif cmd == "STORAGE" and context:
                        reply = payload
                        try:
                            reply.put(context.storage_state())
                        except Exception:
                            reply.put(None)
        except Exception as exc:
            self._error = str(exc)
            if not self._ready.is_set():
                self._ready.set()


def get_lab_paths(framework: Any) -> Dict[str, Path]:
    from interfaces.command_system.builtin.agent.run_store import AgentPathService

    paths = AgentPathService(framework)
    root = paths.root / "browser_lab"
    return {
        "root": root,
        "profile": root / "profile",
        "bundles": root / "bundles",
    }