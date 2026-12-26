#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Entry points for KittyProxy (or other marketplace UIs) running inside the same Python process.

Typical use from an installed KittyProxy checkout::

    from core.browser_lab.kittyproxy_bridge import open_url_in_lab
    open_url_in_lab(framework, "https://lab.local/admin")
"""

from __future__ import annotations

from typing import Any, Optional

from core.browser_lab.proxy_resolve import resolve_proxy_url
from core.browser_lab.runtime import BrowserLabRuntime, get_lab_paths


def _runtime(framework: Any) -> BrowserLabRuntime:
    if not hasattr(framework, "browser_lab_runtime") or framework.browser_lab_runtime is None:
        framework.browser_lab_runtime = BrowserLabRuntime()
    return framework.browser_lab_runtime


def open_url_in_lab(
    framework: Any,
    url: str,
    *,
    auto_proxy: bool = True,
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8080,
) -> bool:
    """Launch or focus the lab browser on ``url`` (proxy optional)."""
    from core.output_handler import print_success

    proxy_url = None
    if auto_proxy:
        proxy_url = resolve_proxy_url(
            framework,
            auto_start=True,
            host=proxy_host,
            port=proxy_port,
        )

    paths = get_lab_paths(framework)
    paths["root"].mkdir(parents=True, exist_ok=True)

    runtime = _runtime(framework)
    if not runtime.start(
        profile_dir=paths["profile"],
        url=url,
        proxy_url=proxy_url,
        headless=False,
    ):
        return False

    print_success(f"KittyBrowser lab opened: {url or runtime.current_url}")
    if proxy_url:
        print_success(f"Proxy: {proxy_url}")
    return True


def export_mission_bundle(
    framework: Any,
    output_path: str,
    *,
    label: str = "",
    seed_url: str = "",
) -> Optional[str]:
    from core.browser_lab.mission_bundle import build_mission_bundle, save_bundle
    from core.browser_lab.proxy_resolve import resolve_proxy_url

    workspace = str(getattr(framework, "current_workspace", "default") or "default")
    runtime = getattr(framework, "browser_lab_runtime", None)
    storage = runtime.export_storage_state() if runtime else None
    proxy_url = resolve_proxy_url(framework, auto_start=False)

    bundle = build_mission_bundle(
        workspace=workspace,
        seed_url=seed_url,
        label=label,
        proxy_url=proxy_url,
        storage_state=storage,
        extra={"source": "kittyproxy_bridge"},
    )
    from pathlib import Path

    saved = save_bundle(Path(output_path), bundle)
    return str(saved)