#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Telegram service panels (browser_server, proxy, MCP, tor, listen, module)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class ServiceAction:
    key: str
    label: str
    console: str
    tier: str  # viewer | operator


@dataclass(frozen=True)
class ServiceDef:
    code: str
    title: str
    actions: Tuple[ServiceAction, ...]


SERVICE_DEFS: Dict[str, ServiceDef] = {
    "bs": ServiceDef(
        code="bs",
        title="Browser server",
        actions=(
            ServiceAction("st", "Status", "browser_server status", "viewer"),
            ServiceAction("go", "Start", "browser_server start", "operator"),
            ServiceAction("sp", "Stop", "browser_server stop", "operator"),
            ServiceAction("se", "Sessions", "browser_server sessions", "viewer"),
            ServiceAction("ur", "URLs", "browser_server urls", "viewer"),
            ServiceAction("in", "Inject help", "browser_server inject", "viewer"),
        ),
    ),
    "px": ServiceDef(
        code="px",
        title="KittyProxy",
        actions=(
            ServiceAction("st", "Status", "proxy status", "viewer"),
            ServiceAction("go", "Start", "proxy start", "operator"),
            ServiceAction("sp", "Stop", "proxy stop", "operator"),
        ),
    ),
    "mc": ServiceDef(
        code="mc",
        title="MCP bridge",
        actions=(
            ServiceAction("st", "Status", "mcp status", "viewer"),
            ServiceAction("go", "Start", "mcp start", "operator"),
            ServiceAction("sp", "Stop", "mcp stop", "operator"),
        ),
    ),
    "tr": ServiceDef(
        code="tr",
        title="Tor routing",
        actions=(
            ServiceAction("st", "Status", "tor status", "viewer"),
            ServiceAction("ck", "Check", "tor check", "viewer"),
            ServiceAction("en", "Enable", "tor enable", "operator"),
            ServiceAction("ds", "Disable", "tor disable", "operator"),
        ),
    ),
    "md": ServiceDef(
        code="md",
        title="Loaded module",
        actions=(
            ServiceAction("sh", "Show options", "show options", "viewer"),
            ServiceAction("in", "Show info", "show info", "viewer"),
            ServiceAction("rn", "Run module", "run", "operator"),
            ServiceAction("bk", "Back", "back", "viewer"),
            ServiceAction("ck", "Check", "check", "operator"),
        ),
    ),
}

LISTEN_CALLBACK_PREFIX = "ln:"


def services_overview(framework) -> str:
    lines = ["Services overview:"]

    bs = getattr(framework, "browser_server", None)
    if bs is not None and getattr(bs, "is_running", lambda: False)():
        host = getattr(bs, "host", "?")
        port = getattr(bs, "port", "?")
        lines.append(f"  browser_server: UP ({host}:{port})")
    else:
        lines.append("  browser_server: stopped")

    proxy_rt = getattr(framework, "kittyproxy_runtime", None) or {}
    proxy = proxy_rt.get("instance")
    if proxy is not None and getattr(proxy, "is_running", lambda: getattr(proxy, "running", False))():
        lines.append(
            f"  proxy: UP ({proxy_rt.get('host', '?')}:{proxy_rt.get('port', '?')})"
        )
    else:
        lines.append("  proxy: stopped")

    mcp = getattr(framework, "_mcp_console", None) or {}
    if mcp.get("running"):
        lines.append(f"  mcp: UP {mcp.get('transport')} :{mcp.get('port')}")
    else:
        lines.append("  mcp: stopped")

    tg = getattr(framework, "_telegram_console", None) or {}
    if tg.get("service") and tg["service"].running:
        role = getattr(tg["service"], "operator", False)
        lines.append(f"  telegram: UP (role={'operator' if role else 'viewer'})")
    else:
        lines.append("  telegram: (this console)")

    lines.append("\nTap /services or a service panel below.")
    lines.append("Codes: bs=browser, px=proxy, mc=MCP, tr=tor, md=module")
    return "\n".join(lines)


def service_keyboard(code: str) -> Optional[Dict[str, Any]]:
    svc = SERVICE_DEFS.get(code)
    if not svc:
        return None
    rows: List[List[Dict[str, str]]] = []
    row: List[Dict[str, str]] = []
    for action in svc.actions:
        row.append({"text": action.label, "callback_data": f"{code}:{action.key}"})
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([{"text": "« Services", "callback_data": "mn:sv"}])
    return {"inline_keyboard": rows}


def services_menu_keyboard() -> Dict[str, Any]:
    return {
        "inline_keyboard": [
            [
                {"text": "Browser", "callback_data": "mn:bs"},
                {"text": "Proxy", "callback_data": "mn:px"},
            ],
            [
                {"text": "MCP", "callback_data": "mn:mc"},
                {"text": "Tor", "callback_data": "mn:tr"},
            ],
            [
                {"text": "Module", "callback_data": "mn:md"},
                {"text": "Listen :4444", "callback_data": "ln:4444"},
            ],
            [{"text": "Overview", "callback_data": "mn:so"}, {"text": "« Menu", "callback_data": "mn:me"}],
        ]
    }


def main_menu_keyboard(*, operator: bool) -> Dict[str, Any]:
    rows = [
        [
            {"text": "Status", "callback_data": "act:status"},
            {"text": "Sessions", "callback_data": "act:sessions"},
        ],
        [
            {"text": "Jobs", "callback_data": "act:jobs"},
            {"text": "Services", "callback_data": "mn:sv"},
        ],
        [
            {"text": "Module", "callback_data": "mn:md"},
            {"text": "Search", "callback_data": "mn:sr"},
        ],
        [{"text": "Help", "callback_data": "act:help"}],
    ]
    if operator:
        rows.insert(
            3,
            [
                {"text": "Run module", "callback_data": "md:rn"},
                {"text": "Browser start", "callback_data": "bs:go"},
            ],
        )
    return {"inline_keyboard": rows}


def resolve_callback(
    data: str,
    *,
    operator: bool,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Return (console_line, tier_override, static_message).
    One of console_line or static_message is set on match.
    """
    if data.startswith(LISTEN_CALLBACK_PREFIX):
        port = data[len(LISTEN_CALLBACK_PREFIX) :].strip()
        if port.isdigit():
            return f"listen -p {port}", "operator", None
        return None, None, "Invalid listen port."

    if data.startswith("act:"):
        action = data.split(":", 1)[1]
        if action in ("status", "sessions", "jobs", "help"):
            return None, None, f"__act__:{action}"
        return None, None, "Unknown action."

    if data.startswith("mn:"):
        sub = data.split(":", 1)[1]
        if sub == "sv":
            return None, None, "__menu__:services"
        if sub == "me":
            return None, None, "__menu__:main"
        if sub == "so":
            return None, None, "__menu__:overview"
        if sub == "sr":
            return None, None, "__hint__:search"
        if sub in SERVICE_DEFS:
            return None, None, f"__panel__:{sub}"
        return None, None, "Unknown menu."

    if ":" not in data:
        return None, None, None

    code, key = data.split(":", 1)
    svc = SERVICE_DEFS.get(code)
    if not svc:
        return None, None, None
    for action in svc.actions:
        if action.key == key:
            if action.tier == "operator" and not operator:
                return (
                    None,
                    None,
                    "Operator role required.\nRestart: telegram start --role operator",
                )
            return action.console, action.tier, None
    return None, None, f"Unknown {svc.title} action."


def service_tier_for_command(command_name: str, args: List[str]) -> Optional[str]:
    """Finer tiers for infrastructure commands (override blanket DANGEROUS)."""
    sub = args[0].lower() if args else ""

    if command_name == "browser_server":
        if not sub or sub in ("status", "sessions", "urls", "inject", "help"):
            return "viewer"
        if sub in ("start", "stop"):
            return "operator"

    if command_name == "proxy":
        if not sub or sub == "status":
            return "viewer"
        if sub in ("start", "stop"):
            return "operator"
        if sub == "interactive":
            return "blocked"

    if command_name == "mcp":
        if not sub or sub in ("status", "cursor", "help"):
            return "viewer"
        if sub in ("start", "stop"):
            return "operator"

    if command_name == "tor":
        if sub in ("status", "check", ""):
            return "viewer"
        if sub in ("enable", "disable"):
            return "operator"

    if command_name == "listen":
        return "operator"

    if command_name == "mobile":
        if sub in ("status", "help", ""):
            return "viewer"
        return "operator"

    return None