#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IMAP STARTTLS or implicit TLS certificate audit."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client, _get_opt
from lib.protocols.tcp.tls_audit import audit_tls_service
from lib.scanner.imap.client import ImapScannerMixin


class Module(Auxiliary, Tcp_scanner_client, ImapScannerMixin):
    __info__ = {
        "name": "IMAP TLS Audit",
        "description": (
            "Audits TLS on IMAP: STARTTLS on cleartext port 143, or direct TLS on 993."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "imap", "tls", "starttls"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {"consumes_capabilities": ["service_identified"]},
        },
    }

    port = OptPort(143, "IMAP port (143 STARTTLS, 993 implicit TLS)", True)
    server_name = OptString("", "SNI override (defaults to target hostname)", False)
    verify_ssl = OptBool(False, "Validate cert against system trust store", False)
    probe_versions = OptBool(True, "Probe accepted TLS versions", False)
    output_file = OptString("", "Optional JSON output", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 143)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} closed")
            return {"error": "port_closed"}

        sni = str(_get_opt(self, "server_name") or "").strip() or host
        implicit = port == 993
        print_info(f"IMAP TLS audit on {host}:{port} (SNI={sni})")

        audit = audit_tls_service(
            host,
            port,
            server_name=sni,
            timeout=max(float(self._timeout()), 10.0),
            verify_ssl=bool(self.verify_ssl),
            probe_versions=bool(self.probe_versions),
            use_starttls=False,
            auto_starttls=not implicit,
        )
        data = audit.to_dict() if hasattr(audit, "to_dict") else dict(audit.__dict__)
        data["target"] = host
        data["implicit_tls"] = implicit

        if not audit.success:
            print_error(audit.error or "TLS audit failed")
        else:
            print_success(f"TLS {audit.tls_version} / {audit.cipher}")
            if audit.findings:
                for row in audit.findings[:6]:
                    print_warning(str(row.get("description", row)))

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data