#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Interactive EtherNet/IP shell for identity and CIP session inspection."""

from typing import Any, Dict, List

from core.output_handler import print_warning
from lib.protocols.ics.cip import decode_read_tag_values
from lib.protocols.ics.enip_client import EnipCipClient, browse_enip_tags, list_identity
from lib.protocols.ics.ics_session_mixin import EnipSessionMixin

from .base_shell import BaseShell


class EnipShell(BaseShell, EnipSessionMixin):
    def __init__(self, session_id: str, session_type: str = "enip", framework=None):
        BaseShell.__init__(self, session_id, session_type)
        self.framework = framework
        self.client: EnipCipClient | None = None
        self.host = "localhost"
        self.port = 44818
        self.builtin_commands = {
            "help": self._cmd_help,
            "clear": self._cmd_clear,
            "history": self._cmd_history,
            "info": self._cmd_info,
            "identity": self._cmd_identity,
            "tags": self._cmd_tags,
            "browse-tags": self._cmd_browse_tags,
            "read-tag": self._cmd_read_tag,
            "cip-identity": self._cmd_cip_identity,
            "session-status": self._cmd_session_status,
            "exit": self._cmd_exit,
            "quit": self._cmd_exit,
            "disconnect": self._cmd_exit,
        }
        self._initialize_connection()

    def _initialize_connection(self):
        try:
            self.client = self.get_enip_client()
            info = self.get_enip_connection_info()
            self.host = str(info.get("host") or "localhost")
            self.port = int(info.get("port") or 44818)
        except Exception as exc:
            print_warning(f"Could not initialize EtherNet/IP connection: {exc}")

    def _require_client(self) -> EnipCipClient:
        if not self.client or not self.client.connected:
            self._initialize_connection()
        if not self.client or not self.client.connected:
            raise RuntimeError("EtherNet/IP connection not available")
        return self.client

    @property
    def shell_name(self) -> str:
        return "enip"

    @property
    def prompt_template(self) -> str:
        return f"enip [{self.host}:{self.port}]> "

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
EtherNet/IP Shell Commands:
=============================
  info              Connection and cached List Identity metadata
  identity          UDP List Identity probe
  tags              Alias for browse-tags
  browse-tags [n]   Read-only CIP symbol browse (max n, default 32)
  read-tag <name>   Read Logix tag (Rockwell) when supported
  cip-identity      CIP Identity object attributes
  session-status    ENIP TCP session registration state
  exit / quit       Leave the shell
"""
        return {"output": text.strip() + "\n", "status": 0, "error": ""}

    def _cmd_clear(self, args: str) -> Dict[str, Any]:
        return {"output": "\033[2J\033[H", "status": 0, "error": ""}

    def _cmd_history(self, args: str) -> Dict[str, Any]:
        return {"output": "\n".join(self.command_history) + "\n", "status": 0, "error": ""}

    def _cmd_info(self, args: str) -> Dict[str, Any]:
        info = self.get_enip_connection_info()
        lines = [f"Host: {info.get('host')}:{info.get('port')}"]
        session = self._resolve_session()
        if session:
            data = self._session_data(session)
            for key in (
                "vendor_name",
                "product_name",
                "revision",
                "serial_number",
                "session_registered",
            ):
                if data.get(key) is not None:
                    lines.append(f"{key}: {data.get(key)}")
        client = self.client
        if client and client.connected:
            lines.append(f"tcp_session: handle=0x{client._session_handle:08X}")
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_identity(self, args: str) -> Dict[str, Any]:
        client = self._require_client()
        devices = list_identity(self.host, self.port, float(client.timeout))
        if not devices:
            return {"output": "No List Identity response.\n", "status": 0, "error": ""}
        lines = []
        for dev in devices[:8]:
            lines.append(
                f"{dev.vendor_name} | {dev.product_name} | rev={dev.revision} "
                f"serial={dev.serial_number}"
            )
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_tags(self, args: str) -> Dict[str, Any]:
        return self._cmd_browse_tags(args)

    def _cmd_browse_tags(self, args: str) -> Dict[str, Any]:
        client = self._require_client()
        limit = int((args or "").strip() or "32")
        tags = client.browse_tags(max_tags=limit, use_pycomm3=True)
        if not tags:
            report = browse_enip_tags(self.host, self.port, float(client.timeout), max_tags=limit)
            tags = report.get("tags") or []
        if not tags:
            return {"output": "No CIP symbols returned.\n", "status": 0, "error": ""}
        return {"output": "\n".join(tags) + "\n", "status": 0, "error": ""}

    def _cmd_read_tag(self, args: str) -> Dict[str, Any]:
        name = (args or "").strip()
        if not name:
            return {"output": "", "status": 1, "error": "Usage: read-tag <TagName>"}
        client = self._require_client()
        reply = client.read_tag_logix(name)
        if not reply or not reply.success:
            err = f"CIP status 0x{(reply.status if reply else 0xFF):02X}"
            return {"output": "", "status": 1, "error": err}
        values = decode_read_tag_values(reply.data)
        if not values:
            return {"output": reply.data.hex() + "\n", "status": 0, "error": ""}
        lines = [f"type=0x{dt:04X} value={val}" for dt, val in values]
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_cip_identity(self, args: str) -> Dict[str, Any]:
        client = self._require_client()
        attrs = client.get_identity_attributes()
        if not attrs:
            return {"output": "No Identity attributes returned.\n", "status": 0, "error": ""}
        lines = [f"{key}: {value}" for key, value in attrs.items()]
        return {"output": "\n".join(lines) + "\n", "status": 0, "error": ""}

    def _cmd_session_status(self, args: str) -> Dict[str, Any]:
        client = self._require_client()
        state = "active" if client.session_active else "tcp-only" if client.connected else "down"
        return {
            "output": f"session={state} handle=0x{client._session_handle:08X}\n",
            "status": 0,
            "error": "",
        }

    def _cmd_exit(self, args: str) -> Dict[str, Any]:
        return {"output": "Disconnecting from EtherNet/IP shell.\n", "status": 0, "error": "", "exit": True}