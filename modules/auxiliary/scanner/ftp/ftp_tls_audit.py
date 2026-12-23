#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FTP AUTH TLS control-channel audit."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client, _get_opt
from lib.protocols.tcp.tls_audit import audit_tls_service


class Module(Auxiliary, Tcp_scanner_client):
    __info__ = {
        "name": "FTP TLS Audit",
        "description": (
            "Negotiates FTP AUTH TLS on the control channel then audits TLS version, "
            "cipher, and certificate (requires FEAT TLS/AUTH TLS)."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "ftp", "tls"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 5,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {"consumes_capabilities": ["service_identified"]},
        },
    }

    port = OptPort(21, "FTP control port", True)
    server_name = OptString("", "SNI override (defaults to target hostname)", False)
    verify_ssl = OptBool(False, "Validate cert against system trust store", False)
    probe_versions = OptBool(True, "Probe accepted TLS versions", False)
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

        sni = str(_get_opt(self, "server_name") or "").strip() or host
        print_info(f"FTP AUTH TLS audit on {host}:{port} (SNI={sni})")

        audit = audit_tls_service(
            host,
            port,
            server_name=sni,
            timeout=max(float(self._timeout()), 10.0),
            verify_ssl=bool(self.verify_ssl),
            probe_versions=bool(self.probe_versions),
            use_starttls=False,
            auto_starttls=True,
        )
        data = audit.to_dict() if hasattr(audit, "to_dict") else dict(audit.__dict__)
        data["target"] = host

        if not audit.success:
            print_error(audit.error or "TLS audit failed (server may not offer AUTH TLS)")
        else:
            print_success(f"TLS {audit.tls_version} / {audit.cipher}")
            for row in (audit.findings or [])[:6]:
                print_warning(str(row.get("description", row)))

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data