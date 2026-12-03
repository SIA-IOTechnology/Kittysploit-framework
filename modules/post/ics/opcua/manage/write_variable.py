#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Write an OPC UA variable node by NodeId (authorized OT lab)."""

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.ics_scanner_client import Ics_scanner_client
from lib.protocols.ics.opcua_client import opcua_available, write_opcua_value


class Module(Post, Ics_scanner_client):
    __info__ = {
        "name": "OPC UA Write Variable",
        "description": "Write a scalar value to an OPC UA node (authorized OT lab)",
        "author": "KittySploit Team",
        "session_type": SessionType.OPCUA,
        "tags": ["ics", "opcua", "manage", "post"],
        "agent": {"risk": "critical", "approval_required": True, "effects": ["ics_write"]},
    }

    port = OptPort(ICS_PROTOCOL_PORTS["opcua"], "OPC UA TCP port", True)
    ssl = OptBool(False, "Use opc.tcp+ssl", False)
    node_id = OptString("ns=2;i=1", "NodeId to write", True)
    value = OptString("0", "Value to write (string; coerced server-side)", True)
    dry_run = OptBool(True, "Only print intent, do not write", False)

    def check(self):
        if not opcua_available():
            print_error("opcua library not available (pip install asyncua)")
            return False
        return bool(self._session_data() or self._host())

    def run(self):
        if not self.check():
            return False
        session_data = self._session_data()
        host = session_data.get("host") if session_data else self._host()
        port = int(session_data.get("port") or self._port()) if session_data else self._port()
        endpoint = str(session_data.get("endpoint") or "") if session_data else ""
        username = str(session_data.get("username") or "") if session_data else ""
        password = str(session_data.get("password") or "") if session_data else ""
        use_ssl = bool(session_data.get("ssl", bool(self.ssl))) if session_data else bool(self.ssl)
        node = str(self.node_id or "").strip()
        raw_val = str(self.value if self.value is not None else "0")
        if not host:
            print_error("Target host required")
            return False

        print_status(f"Write {raw_val!r} -> {node} on {host}:{port}")
        if self.dry_run:
            print_warning("dry_run — not writing")
            return True

        ok, status = write_opcua_value(
            host,
            port,
            node,
            raw_val,
            use_ssl,
            username=username,
            password=password,
            endpoint=endpoint,
        )
        if not ok:
            print_error(status)
            return False
        print_success(f"Write complete ({status})")
        return True

    def _session_data(self):
        try:
            sid = str(self.session_id or "").strip()
            if not sid or not self.framework or not hasattr(self.framework, "session_manager"):
                return {}
            session = self.framework.session_manager.get_session(sid)
            if not session or str(session.session_type).lower() != "opcua":
                return {}
            return session.data or {}
        except Exception:
            return {}