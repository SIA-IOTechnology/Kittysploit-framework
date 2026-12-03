#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Shared startup logic for ``core.browser_server.BrowserServer``."""

from __future__ import annotations

import threading
import time
from typing import Any, Optional

from core.output_handler import print_error, print_info, print_status, print_success, print_warning


def display_url_host(bind_host: str) -> str:
    host = str(bind_host or "").strip()
    if host in ("0.0.0.0", ""):
        return "127.0.0.1"
    return host


def start_browser_server(
    framework: Any,
    *,
    host: str = "0.0.0.0",
    port: int = 8080,
    timeout: int = 30,
    obfuscate_js: bool = False,
    obfuscation_level: str = "simple",
    start_thread: bool = True,
    wait_for_ready: bool = True,
    max_attempts: int = 5,
) -> bool:
    """Attach and start ``BrowserServer`` on *framework*; returns True when listening."""
    if (
        hasattr(framework, "browser_server")
        and framework.browser_server
        and framework.browser_server.is_running()
    ):
        print_warning("Browser server is already running")
        return True

    host = str(host or "0.0.0.0").strip()
    port = int(port or 8080)
    timeout = int(timeout or 30)

    print_status(f"Starting browser server on {host}:{port}")
    print_status(f"Request timeout: {timeout} seconds")
    if obfuscate_js:
        print_status(f"JavaScript obfuscation: ENABLED ({obfuscation_level})")
    else:
        print_status("JavaScript obfuscation: DISABLED")

    try:
        from core.browser_server import BrowserServer

        framework.browser_server = BrowserServer(
            host=host,
            port=port,
            timeout=timeout,
            framework=framework,
            obfuscate_js=obfuscate_js,
            obfuscation_level=obfuscation_level,
        )

        if start_thread:
            server_thread = threading.Thread(
                target=framework.browser_server.start,
                daemon=True,
            )
            server_thread.start()
        else:
            framework.browser_server.start()

        url_host = display_url_host(host)

        def _print_urls() -> None:
            print_status(f"Injection script available at: http://{url_host}:{port}/inject.js")
            print_status(f"XSS injection script: http://{url_host}:{port}/xss.js")
            print_status(f"Management interface: http://{url_host}:{port}/admin")
            print_status(f"Test page: http://{url_host}:{port}/test")
            if host == "0.0.0.0":
                print_info("(Listening on all interfaces; use this machine's IP from other hosts)")

        if not wait_for_ready:
            print_success("Browser server start requested")
            _print_urls()
            return True

        for _ in range(max_attempts):
            time.sleep(0.5)
            if framework.browser_server.is_running():
                print_success("Browser server started successfully!")
                _print_urls()
                return True

        time.sleep(0.5)
        if framework.browser_server.is_running():
            print_success("Browser server started successfully!")
            _print_urls()
            return True

        print_error("Failed to start browser server (timeout waiting for server to start)")
        return False
    except Exception as exc:
        print_error(f"Error starting browser server: {exc}")
        return False


def stop_browser_server(framework: Any) -> bool:
    if not hasattr(framework, "browser_server") or not framework.browser_server:
        print_warning("Browser server is not running")
        return True
    if not framework.browser_server.is_running():
        print_warning("Browser server is not running")
        return True
    try:
        framework.browser_server.stop()
        return True
    except Exception as exc:
        print_error(f"Error stopping browser server: {exc}")
        return False