#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Interactive shell for CI/CD API sessions."""

from typing import Any, Dict

from core.output_handler import print_error, print_info, print_success

from .base_shell import BaseShell


class CicdShell(BaseShell):
    def __init__(self, session_id: str, session_type: str = "cicd", framework=None):
        super().__init__(session_id, session_type)
        self.framework = framework
        self.platform = "cicd"
        self.base_url = ""
        self._client = None
        self.builtin_commands = {
            "help": self._cmd_help,
            "clear": self._cmd_clear,
            "history": self._cmd_history,
            "whoami": self._cmd_whoami,
            "get": self._cmd_get,
            "exit": self._cmd_exit,
            "quit": self._cmd_exit,
            "disconnect": self._cmd_exit,
        }
        self._initialize()

    def _initialize(self):
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return
        session = self.framework.session_manager.get_session(self.session_id)
        if not session or not session.data:
            return
        self.platform = str(session.data.get("platform") or "cicd")
        self.base_url = str(session.data.get("base_url") or "")
        listener_id = session.data.get("listener_id")
        if listener_id and hasattr(self.framework, "active_listeners"):
            listener = self.framework.active_listeners.get(listener_id)
            if listener and hasattr(listener, "_session_connections"):
                self._client = listener._session_connections.get(self.session_id)
        if self._client is None and session.data.get("cicd_client"):
            self._client = session.data.get("cicd_client")

    @property
    def shell_name(self) -> str:
        return "cicd"

    @property
    def prompt_template(self) -> str:
        return f"cicd [{self.platform}]> "

    def get_prompt(self) -> str:
        return self.prompt_template

    def _cmd_help(self, _args: str = "") -> Dict[str, Any]:
        lines = [
            "whoami  — probe API identity",
            "get <path>  — HTTP GET relative to base URL",
        ]
        return {"output": "\n".join(lines), "status": 0, "error": ""}

    def _cmd_whoami(self, _args: str = "") -> Dict[str, Any]:
        if not self._client or not hasattr(self._client, "ping"):
            return {"output": "", "status": 1, "error": "CI/CD client not available"}
        probe = self._client.ping()
        return {"output": str(probe), "status": 0 if probe.get("ok") else 1, "error": ""}

    def _cmd_get(self, args: str = "") -> Dict[str, Any]:
        path = (args or "").strip() or "/"
        if not self._client:
            return {"output": "", "status": 1, "error": "CI/CD client not available"}
        try:
            resp = self._client.request("GET", path)
            body = (resp.text or "")[:8000]
            return {
                "output": f"HTTP {resp.status_code}\n{body}",
                "status": 0 if resp.status_code < 400 else 1,
                "error": "",
            }
        except Exception as exc:
            return {"output": "", "status": 1, "error": str(exc)}

    def execute_command(self, command: str) -> Dict[str, Any]:
        if not command.strip():
            return {"output": "", "status": 0, "error": ""}
        self.add_to_history(command)
        parts = command.strip().split(None, 1)
        verb = parts[0].lower()
        args = parts[1] if len(parts) > 1 else ""
        handler = self.builtin_commands.get(verb)
        if handler:
            return handler(args)
        if verb == "get" or command.startswith("/"):
            return self._cmd_get(command if command.startswith("/") else args)
        return {"output": "", "status": 1, "error": f"Unknown command: {verb}"}