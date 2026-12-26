#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Resolve or start KittyProxy for the operator lab browser."""

from __future__ import annotations

import time
from typing import Any, Dict, Optional, Tuple


def _runtime_state(framework: Any) -> Dict[str, Any]:
    if not hasattr(framework, "kittyproxy_runtime"):
        framework.kittyproxy_runtime = {
            "instance": None,
            "host": None,
            "port": None,
            "started_at": None,
            "configured_proxy_url": None,
            "previous_proxy_config": None,
        }
    return framework.kittyproxy_runtime


def _proxy_alive(state: Dict[str, Any]) -> bool:
    instance = state.get("instance")
    if not instance:
        return False
    thread = getattr(instance, "thread", None)
    return bool(thread and thread.is_alive())


def client_proxy_host(bind_host: str) -> str:
    if bind_host in ("0.0.0.0", "::", ""):
        return "127.0.0.1"
    return bind_host


def start_kittyproxy(
    framework: Any,
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    configure_framework: bool = True,
) -> Tuple[bool, Optional[str]]:
    """Start headless KittyProxy; return (ok, proxy_url for clients)."""
    from core.output_handler import print_error, print_info

    state = _runtime_state(framework)
    if _proxy_alive(state):
        url = state.get("configured_proxy_url")
        if not url and state.get("host") and state.get("port"):
            url = f"http://{client_proxy_host(state['host'])}:{state['port']}"
        return True, url

    try:
        from core.utils.kittyproxy_path import ensure_kittyproxy_path, kittyproxy_install_hint

        if not ensure_kittyproxy_path():
            print_error("KittyProxy is not installed.")
            print_info(kittyproxy_install_hint())
            return False, None
        from kittyproxy.proxy_core import MitmProxyWrapper
    except ImportError as exc:
        print_error(f"Could not load KittyProxy: {exc}")
        return False, None

    try:
        proxy = MitmProxyWrapper(host=host, port=port, api_host=None, api_port=None)
        proxy.start()
        time.sleep(0.2)
        if not proxy.thread.is_alive():
            print_error("KittyProxy failed to start")
            return False, None

        state["instance"] = proxy
        state["host"] = host
        state["port"] = port
        state["started_at"] = time.time()

        client_host = client_proxy_host(host)
        proxy_url = f"http://{client_host}:{port}"
        state["configured_proxy_url"] = proxy_url

        if configure_framework and hasattr(framework, "configure_proxy"):
            try:
                if hasattr(framework, "get_proxy_config"):
                    state["previous_proxy_config"] = framework.get_proxy_config()
                framework.configure_proxy(True, client_host, port, scheme="http")
            except Exception:
                pass
        return True, proxy_url
    except Exception as exc:
        print_error(f"Failed to start KittyProxy: {exc}")
        return False, None


def resolve_proxy_url(
    framework: Any,
    *,
    auto_start: bool = False,
    host: str = "127.0.0.1",
    port: int = 8080,
) -> Optional[str]:
    state = _runtime_state(framework)
    if _proxy_alive(state):
        url = state.get("configured_proxy_url")
        if url:
            return url
        if state.get("host") and state.get("port"):
            return f"http://{client_proxy_host(state['host'])}:{state['port']}"

    if hasattr(framework, "get_proxy_config"):
        try:
            cfg = framework.get_proxy_config() or {}
            if cfg.get("enabled") and cfg.get("host") and cfg.get("port"):
                scheme = str(cfg.get("scheme") or "http")
                return f"{scheme}://{cfg['host']}:{cfg['port']}"
        except Exception:
            pass

    if auto_start:
        ok, url = start_kittyproxy(framework, host=host, port=port)
        if ok:
            return url
    return None