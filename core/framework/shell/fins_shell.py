#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Interactive Omron FINS shell."""

from typing import Any, Dict, List

from core.output_handler import print_warning
from lib.protocols.ics.fins_client import (
    describe_controller_status,
    format_fins_words,
)
from lib.protocols.ics.ics_session_mixin import FinsSessionMixin

from .base_shell import BaseShell


class FinsShell(BaseShell, FinsSessionMixin):
    def __init__(self, session_id: str, session_type: str = "fins", framework=None):
        BaseShell.__init__(self, session_id, session_type)
        self.framework = framework
        self.client = None
        self.host = "localhost"
        self.port = 9600
        self.dest_node = 1
        self.builtin_commands = {
            "help": self._cmd_help,
            "clear": self._cmd_clear,
            "history": self._cmd_history,
            "info": self._cmd_info,
            "controller-status": self._cmd_controller_status,
            "read-dm": self._cmd_read_dm,
            "read-area": self._cmd_read_area,
            "exit": self._cmd_exit,
            "quit": self._cmd_exit,
            "disconnect": self._cmd_exit,
        }
        self._initialize_connection()

    def _initialize_connection(self):
        try:
            self.client = self.get_fins_client()
            info = self.get_fins_connection_info()
            self.host = str(info.get("host") or "localhost")
            self.port = int(info.get("port") or 9600)
            self.dest_node = int(info.get("dest_node") or 1)
        except Exception as exc:
            print_warning(f"Could not initialize FINS connection: {exc}")

    def _require_client(self):
        if not self.client or not self.client.connected:
            self._initialize_connection()
        if not self.client or not self.client.connected:
            raise RuntimeError("FINS connection not available")
        return self.client

    @property
    def shell_name(self) -> str:
        return "fins"

    @property
    def prompt_template(self) -> str:
        return f"fins [{self.host}:node{self.dest_node}]> "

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
FINS Shell Commands (Omron):
============================
  info                  Connection metadata
  controller-status     CPU status read (FINS 0601)
  read-dm <addr> [cnt]  Read DM words (default count 8)
  read-area <AREA> <addr> [cnt]
                        Read CIO/WR/HR/AR/DM words
  exit / quit           Leave the shell
"""
        return {"output": text.strip() + "\n", "status": 0, "error": ""}

    def _cmd_clear(self, args: str) -> Dict[str, Any]:
        return {"output": "\033[2J\033[H", "status": 0, "error": ""}

    def _cmd_history(self, args: str) -> Dict[str, Any]:
        return {"output": "\n".join(self.command_history) + "\n", "status": 0, "error": ""}

    def _cmd_info(self, args: str) -> Dict[str, Any]:
        info = self.get_fins_connection_info()
        lines = [
            f"Host: {info.get('host')}:{info.get('port')}",
            f"Transport: {info.get('transport')}",
            f"Destination node (DA1): {info.get('dest_node')}",
        ]
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_controller_status(self, args: str) -> Dict[str, Any]:
        client = self._require_client()
        result = client.read_controller_status()
        if not result.success:
            return {"output": "", "status": 1, "error": result.error or f"0x{result.end_code:04X}"}
        text = describe_controller_status(result.data)
        return {"output": text + "\n", "status": 0, "error": ""}

    def _cmd_read_dm(self, args: str) -> Dict[str, Any]:
        parts = (args or "").split()
        if not parts:
            return {"output": "", "status": 1, "error": "Usage: read-dm <addr> [count]"}
        address = int(parts[0])
        count = int(parts[1]) if len(parts) > 1 else 8
        return self._read_area("DM", address, count)

    def _cmd_read_area(self, args: str) -> Dict[str, Any]:
        parts = (args or "").split()
        if len(parts) < 2:
            return {"output": "", "status": 1, "error": "Usage: read-area <AREA> <addr> [count]"}
        area = parts[0].upper()
        address = int(parts[1])
        count = int(parts[2]) if len(parts) > 2 else 8
        return self._read_area(area, address, count)

    def _read_area(self, area: str, address: int, count: int) -> Dict[str, Any]:
        client = self._require_client()
        result = client.read_memory_area(area, address, count)
        if not result.success:
            return {"output": "", "status": 1, "error": result.error or f"0x{result.end_code:04X}"}
        words = format_fins_words(result.data)
        lines = [f"{area}{address + i} = {val}" for i, val in enumerate(words)]
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_exit(self, args: str) -> Dict[str, Any]:
        return {"output": "Disconnecting from FINS shell.\n", "status": 0, "error": "", "exit": True}