#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Interactive Mitsubishi SLMP (MC Protocol 3E) shell."""

from typing import Any, Dict, List

from core.output_handler import print_warning
from lib.protocols.ics.ics_session_mixin import SlmpSessionMixin
from lib.protocols.ics.slmp_client import describe_slmp_end_code, format_slmp_words

from .base_shell import BaseShell


class SlmpShell(BaseShell, SlmpSessionMixin):
    def __init__(self, session_id: str, session_type: str = "slmp", framework=None):
        BaseShell.__init__(self, session_id, session_type)
        self.framework = framework
        self.client = None
        self.host = "localhost"
        self.port = 5007
        self.builtin_commands = {
            "help": self._cmd_help,
            "clear": self._cmd_clear,
            "history": self._cmd_history,
            "info": self._cmd_info,
            "read-d": self._cmd_read_d,
            "read-device": self._cmd_read_device,
            "exit": self._cmd_exit,
            "quit": self._cmd_exit,
            "disconnect": self._cmd_exit,
        }
        self._initialize_connection()

    def _initialize_connection(self):
        try:
            self.client = self.get_slmp_client()
            info = self.get_slmp_connection_info()
            self.host = str(info.get("host") or "localhost")
            self.port = int(info.get("port") or 5007)
        except Exception as exc:
            print_warning(f"Could not initialize SLMP connection: {exc}")

    def _require_client(self):
        if not self.client or not self.client.connected:
            self._initialize_connection()
        if not self.client or not self.client.connected:
            raise RuntimeError("SLMP connection not available")
        return self.client

    @property
    def shell_name(self) -> str:
        return "slmp"

    @property
    def prompt_template(self) -> str:
        return f"slmp [{self.host}:{self.port}]> "

    def get_prompt(self) -> str:
        return self.prompt_template

    def get_available_commands(self) -> List[str]:
        return list(self.builtin_commands.keys())

    def execute_command(self, command: str) -> Dict[str, Any]:
        if not command.strip():
            return {"output": "", "status": 0, "error": ""}
        self.add_to_history(command)
        parts = command.strip().split(None, 1)
        cmd = parts[0].lower()
        args = parts[1] if len(parts) > 1 else ""
        if cmd in self.builtin_commands:
            try:
                return self.builtin_commands[cmd](args)
            except Exception as exc:
                return {"output": "", "status": 1, "error": str(exc)}
        return {"output": "", "status": 1, "error": f"Unknown command: {cmd}. Type help."}

    def _cmd_help(self, args: str) -> Dict[str, Any]:
        text = """
SLMP Shell Commands (Mitsubishi MC 3E):
========================================
  info                       Connection details
  read-d <addr> [count]      Read D register words
  read-device <DEV> <addr> [count]
                             Read M/W/R/B/… words
  exit / quit                Leave the shell
"""
        return {"output": text.strip() + "\n", "status": 0, "error": ""}

    def _cmd_clear(self, args: str) -> Dict[str, Any]:
        return {"output": "\033[2J\033[H", "status": 0, "error": ""}

    def _cmd_history(self, args: str) -> Dict[str, Any]:
        return {"output": "\n".join(self.command_history) + "\n", "status": 0, "error": ""}

    def _cmd_info(self, args: str) -> Dict[str, Any]:
        info = self.get_slmp_connection_info()
        lines = [f"Host: {info.get('host')}:{info.get('port')}", "Protocol: MC 3E (SLMP)"]
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_read_d(self, args: str) -> Dict[str, Any]:
        parts = (args or "").split()
        if not parts:
            return {"output": "", "status": 1, "error": "Usage: read-d <addr> [count]"}
        address = int(parts[0])
        count = int(parts[1]) if len(parts) > 1 else 8
        return self._read_device("D", address, count)

    def _cmd_read_device(self, args: str) -> Dict[str, Any]:
        parts = (args or "").split()
        if len(parts) < 2:
            return {"output": "", "status": 1, "error": "Usage: read-device <DEV> <addr> [count]"}
        device = parts[0].upper()
        address = int(parts[1])
        count = int(parts[2]) if len(parts) > 2 else 8
        return self._read_device(device, address, count)

    def _read_device(self, device: str, address: int, count: int) -> Dict[str, Any]:
        client = self._require_client()
        result = client.read_device_words(device, address, count)
        if not result.success:
            return {
                "output": "",
                "status": 1,
                "error": result.error or describe_slmp_end_code(result.end_code),
            }
        words = format_slmp_words(result.data)
        lines = [f"{device}{address + i} = {val}" for i, val in enumerate(words)]
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_exit(self, args: str) -> Dict[str, Any]:
        return {"output": "Disconnecting from SLMP shell.\n", "status": 0, "error": "", "exit": True}