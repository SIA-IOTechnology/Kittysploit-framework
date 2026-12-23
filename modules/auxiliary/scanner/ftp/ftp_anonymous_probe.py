#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FTP anonymous/guest login probe (lightweight, no full tree walk)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.ftp.detectors import probe_ftp_anonymous


class Module(Auxiliary, Tcp_scanner_client):
    __info__ = {
        "name": "FTP Anonymous Login Probe",
        "description": (
            "Attempts anonymous FTP login and optionally captures a short NLST "
            "preview of the remote working directory."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "ftp", "anonymous"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 6,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "consumes_capabilities": ["service_identified"],
                "produces_capabilities": [
                    {"capability": "anonymous_ftp", "from_detail": "anonymous"},
                ],
            },
        },
    }

    port = OptPort(21, "FTP control port", True)
    username = OptString("anonymous", "FTP username to try", False)
    password = OptString("anonymous@", "FTP password for anonymous user", False)
    output_file = OptString("", "Optional JSON output", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 21)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} closed")
            return {"error": "port_closed"}

        probe = probe_ftp_anonymous(
            host,
            port=port,
            timeout=float(self._timeout()),
            username=str(self.username or "anonymous"),
            password=str(self.password or "anonymous@"),
        )
        data = dict(probe)
        data["target"] = host
        data["port"] = port

        if not probe.get("detected"):
            print_error(probe.get("error") or "FTP connection failed")
            return data

        if probe.get("anonymous"):
            print_error(f"Anonymous FTP login succeeded on {host}:{port}")
            if probe.get("cwd"):
                print_info(f"CWD: {probe['cwd']}")
            preview = str(probe.get("list_preview") or "")
            if preview:
                print_info(f"NLST preview: {preview[:200]}")
        else:
            print_success("Anonymous login not accepted")
            if probe.get("error"):
                print_info(str(probe["error"])[:120])

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data