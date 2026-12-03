#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Read an OPC UA variable node by NodeId."""

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.ics_scanner_client import Ics_scanner_client
from lib.protocols.ics.opcua_client import opcua_available, read_opcua_value


class Module(Post, Ics_scanner_client):
    __info__ = {
        "name": "OPC UA Read Variable",
        "description": "Read a single OPC UA node value (authorized OT lab)",
        "author": "KittySploit Team",
        "session_type": SessionType.OPCUA,
        "tags": ["ics", "opcua", "manage", "post"],
        "agent": {"risk": "intrusive", "approval_required": True, "effects": ["network_probe"]},
    }

    port = OptPort(ICS_PROTOCOL_PORTS["opcua"], "OPC UA TCP port", True)
    ssl = OptBool(False, "Use opc.tcp+ssl", False)
    node_id = OptString("ns=2;i=1", "NodeId to read", True)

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
        if not host:
            print_error("Target host required")
            return False

        print_status(f"Reading {node} on {host}:{port}")
        value, status = read_opcua_value(
            host,
            port,
            node,
            use_ssl,
            username=username,
            password=password,
            endpoint=endpoint,
        )
        if value is None and status and not str(status).startswith("ok"):
            print_error(status)
            return False
        print_success(f"Value: {value!r} ({status})")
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