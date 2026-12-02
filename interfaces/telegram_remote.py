#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Telegram remote control: policy, native snapshots, and console dispatch."""

from __future__ import annotations

import contextlib
import io
import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from interfaces.command_system.command_parser import split_command_line
from interfaces.mcp_kittysploit_bridge import (
    ALWAYS_BLOCKED_COMMANDS,
    DANGEROUS_COMMANDS,
    MCPCommandBridge,
    READ_ONLY_COMMANDS,
    STATEFUL_SAFE_COMMANDS,
)
from interfaces.telegram_services import (
    main_menu_keyboard,
    service_keyboard,
    services_menu_keyboard,
    services_overview,
    service_tier_for_command,
)

OPERATOR_BLOCKED = ALWAYS_BLOCKED_COMMANDS | {
    "interpreter",
    "shell",
    "collab_chat",
    "irc",
    "clear",
    "exit",
}

SESSION_INTERACTIVE = {"interact", "access", "shell"}


def normalize_console_line(command_line: str) -> str:
    parts = split_command_line(command_line)
    if not parts:
        return command_line

    cmd = parts[0].lower()
    args = parts[1:]

    if cmd == "sessions":
        if not args:
            return "sessions list"
        sub = args[0].lower()
        if sub in ("-l", "--list", "ls"):
            return "sessions list"
        if sub.isdigit() and len(args) == 1:
            return f"sessions access {sub}"
    if cmd == "jobs":
        if not args:
            return "jobs --list"
        if args[0].lower() in ("-l", "list"):
            return "jobs --list"
    return command_line


def classify_telegram_command(command_line: str) -> Dict[str, Any]:
    line = normalize_console_line(command_line)
    parts = split_command_line(line)
    if not parts:
        return {"tier": "invalid", "reason": "Empty command.", "line": line}

    name = parts[0].lower()
    args = [str(a).lower() for a in parts[1:]]

    if name in OPERATOR_BLOCKED:
        return {
            "tier": "blocked",
            "reason": "This command cannot be run from Telegram.",
            "line": line,
        }

    if name == "sessions":
        if not args or args[0] == "list":
            return {"tier": "viewer", "reason": "List sessions.", "line": "sessions list"}
        if args[0] in SESSION_INTERACTIVE:
            return {
                "tier": "blocked",
                "reason": "Interactive session attach is not available on Telegram; use /exec.",
                "line": line,
            }
        if args[0] in ("kill", "run"):
            return {"tier": "operator", "reason": "Session mutation.", "line": line}
        if args[0] == "access" and len(args) >= 2:
            return {"tier": "viewer", "reason": "Session metadata.", "line": line}

    if name == "jobs":
        blob = " ".join(args).lower()
        if any(token in blob for token in ("--kill", "-k", "--kill-all", "--clear")):
            return {"tier": "operator", "reason": "Job control.", "line": line}
        return {"tier": "viewer", "reason": "List or inspect jobs.", "line": normalize_console_line(line)}

    infra_tier = service_tier_for_command(name, args)
    if infra_tier == "blocked":
        return {
            "tier": "blocked",
            "reason": "Interactive command is not available on Telegram.",
            "line": line,
        }
    if infra_tier == "viewer":
        return {"tier": "viewer", "reason": "Service status.", "line": line}
    if infra_tier == "operator":
        return {"tier": "operator", "reason": "Service control.", "line": line}

    if name in READ_ONLY_COMMANDS or name in STATEFUL_SAFE_COMMANDS:
        return {"tier": "viewer", "reason": "Console command.", "line": line}

    if name in DANGEROUS_COMMANDS:
        return {"tier": "operator", "reason": "Execution or environment change.", "line": line}

    return {"tier": "operator", "reason": "Unknown command; operator role required.", "line": line}


class TelegramRemoteExecutor:
    """Dispatch Telegram requests with viewer/operator tiers and native summaries."""

    def __init__(self, framework, *, operator: bool = False) -> None:
        self.framework = framework
        self.operator = bool(operator)
        self._bridge = MCPCommandBridge(framework)

    def role_label(self) -> str:
        return "operator" if self.operator else "viewer"

    def format_status(self) -> str:
        state = self._bridge.get_state()
        workspace = state.get("workspace") or "(unknown)"
        sessions = state.get("sessions") or {}
        module = state.get("current_module")
        module_path = (module or {}).get("path") or "(none)"
        return (
            "KittySploit remote\n"
            f"role: {self.role_label()}\n"
            f"workspace: {workspace}\n"
            f"module: {module_path}\n"
            f"sessions: {sessions.get('standard', 0)} shell / {sessions.get('browser', 0)} browser\n"
            f"services: /services (browser_server, proxy, mcp, tor)"
        )

    def format_services(self) -> str:
        return services_overview(self.framework)

    def format_sessions(self) -> str:
        from core.mission_board.session_bridge import list_sessions_payload

        payload = list_sessions_payload(self.framework)
        if not payload.get("ok"):
            return f"Sessions unavailable: {payload.get('error', 'unknown')}"
        rows = payload.get("sessions") or []
        if not rows:
            return "No active sessions."
        lines = ["Sessions:"]
        for row in rows[:40]:
            sid = row.get("id", "")[:8]
            kind = row.get("kind", "?")
            host = row.get("host", "?")
            stype = row.get("session_type", "?")
            status = row.get("status", "?")
            user = row.get("user") or ""
            extra = f" user={user}" if user else ""
            lines.append(f"  {sid}.. [{kind}] {host} {stype} ({status}){extra}")
        if len(rows) > 40:
            lines.append(f"  … and {len(rows) - 40} more")
        lines.append("Use /sessions for the interactive menu.")
        return "\n".join(lines)

    def format_session_detail(self, session_id: str) -> str:
        from core.mission_board.session_bridge import session_detail_payload

        payload = session_detail_payload(self.framework, session_id.strip())
        if not payload.get("ok"):
            return f"Session not found: {session_id}"
        session = payload.get("session") or {}
        safe = {
            k: session.get(k)
            for k in (
                "id",
                "kind",
                "host",
                "port",
                "session_type",
                "status",
                "platform",
                "user",
                "module_path",
                "target",
                "last_seen",
            )
            if session.get(k) is not None
        }
        return "Session:\n" + json.dumps(safe, indent=2, default=str)[:3500]

    def format_jobs(self) -> str:
        from core.job_manager import global_job_manager

        jobs = global_job_manager.get_all_jobs() or {}
        if not jobs:
            return "No background jobs."
        lines = ["Jobs:"]
        for job_id, job in sorted(jobs.items()):
            started = job.get("started_at")
            if isinstance(started, datetime):
                started_s = started.strftime("%Y-%m-%d %H:%M:%S")
            else:
                started_s = str(started or "")
            lines.append(
                f"  {job_id} | {job.get('name', '?')} | {str(job.get('status', '')).upper()} | {started_s}"
            )
        lines.append("Operator: jobs --kill <id>")
        return "\n".join(lines)

    def session_exec(self, session_id: str, command: str) -> str:
        if not self.operator:
            return (
                "Operator role required for /exec.\n"
                "Restart: telegram start --role operator"
            )
        from core.mission_board.session_bridge import run_remote_command

        wait = 15.0 if str(command).strip() else 0
        result = run_remote_command(
            self.framework,
            session_id,
            command,
            browser_wait_seconds=wait,
        )
        if not result.get("ok"):
            return f"Exec failed: {result.get('error', result.get('status', 'unknown'))}"
        out = (result.get("output") or "").strip()
        err = (result.get("error") or "").strip()
        status = result.get("status", "")
        body = out or err or "(no output)"
        prefix = f"Session {session_id[:8]}.."
        if status == "pending":
            prefix += " (pending poll)"
        elif status == "queued":
            prefix += " (queued)"
        return f"{prefix}\n{body}"[:4000]

    def session_kill(self, session_id: str) -> str:
        if not self.operator:
            return "Operator role required. Restart with telegram start --role operator"
        from core.mission_board.session_bridge import kill_session_remote

        result = kill_session_remote(self.framework, session_id)
        if result.get("ok"):
            return f"Session killed: {session_id[:12]}"
        return f"Kill failed: {result.get('error', 'unknown')}"

    def run_console(self, command_line: str) -> Tuple[bool, str]:
        policy = classify_telegram_command(command_line)
        tier = policy.get("tier")
        line = policy.get("line") or command_line

        if tier == "invalid":
            return False, policy.get("reason", "Invalid command.")
        if tier == "blocked":
            return False, policy.get("reason", "Blocked.")
        if tier == "operator" and not self.operator:
            return False, (
                f"Denied ({policy.get('reason', 'operator')}).\n"
                "Viewer mode allows search, status, sessions, jobs, show, use, set.\n"
                "Restart with: telegram start --role operator"
            )

        stdout = io.StringIO()
        stderr = io.StringIO()
        parts = split_command_line(line)
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            success = bool(
                self._bridge._ensure_registry().execute_command(
                    parts[0],
                    parts[1:],
                    framework=self.framework,
                )
            )
        out = (stdout.getvalue() or "").strip()
        err = (stderr.getvalue() or "").strip()
        body = out or err or "(no output)"
        header = "ok" if success else "failed"
        return success, f"{header} — {line}\n\n{body}"[:4000]

    def help_text(self) -> str:
        base = (
            "KittySploit Telegram control panel\n"
            f"Role: {self.role_label()}\n\n"
            "Panels:\n"
            "  /menu      main buttons\n"
            "  /services  browser_server, proxy, mcp, tor, listen\n"
            "  /status /jobs\n"
            "  /sessions  — pick session → Open shell chat\n"
            "  /focus [n]  shell chat on session index (all messages = commands)\n"
            "  /unfocus    leave shell chat\n"
            "  /search <query>\n"
            "  Bottom buttons: Menu, Sessions, Status, Services\n"
            "  In shell chat: whoami/id/… buttons; ..search = kittyconsole\n"
            "  /listen <port>   (operator)\n"
        )
        if self.operator:
            base += (
                "  /exec <id> <cmd>  /kill <id>\n"
                "  /cmd <line>       any console command (run, use, listen, …)\n"
            )
        else:
            base += (
                "  /cmd <line>       search, show, use, set, browser_server status, …\n"
            )
        base += (
            "\nPlain text = console line.\n"
            "Operator: telegram start --role operator"
        )
        return base

    def inline_keyboard(self) -> Dict[str, Any]:
        return main_menu_keyboard(operator=self.operator)

    def services_keyboard(self) -> Dict[str, Any]:
        return services_menu_keyboard()

    def service_panel_keyboard(self, code: str) -> Optional[Dict[str, Any]]:
        return service_keyboard(code)