#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SMTP STARTTLS certificate and cipher audit."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client, _get_opt
from lib.scanner.smtp.client import SmtpScannerMixin
from lib.protocols.tcp.tls_audit import audit_tls_service


class Module(Auxiliary, Tcp_scanner_client, SmtpScannerMixin):
    __info__ = {
        "name": "SMTP STARTTLS Audit",
        "description": (
            "Negotiates SMTP STARTTLS then audits TLS version, cipher suite, and "
            "presented certificate (expiry, SAN, weak crypto signals)."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "smtp", "tls", "starttls"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "consumes_capabilities": ["service_identified"],
                "suggested_followups": [],
            },
        },
    }

    port = OptPort(587, "SMTP port (587/25/465)", True)
    server_name = OptString("", "SNI override (defaults to target hostname)", False)
    verify_ssl = OptBool(False, "Validate cert against system trust store", False)
    probe_versions = OptBool(True, "Probe accepted TLS versions", False)
    output_file = OptString("", "Optional JSON output", False)

    def run(self):
        host = self._host()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 587)
        if not self.is_tcp_open(host=host, port=port):
            print_error(f"TCP {host}:{port} closed")
            return {"error": "port_closed"}

        sni = str(_get_opt(self, "server_name") or "").strip() or host
        print_info(f"SMTP STARTTLS audit on {host}:{port} (SNI={sni})")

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

        if not audit.success:
            print_error(audit.error or "TLS audit failed (STARTTLS may be unavailable on this port)")
            if port == 465:
                print_info("Tip: port 465 may use implicit TLS — try auxiliary/scanner/tcp/ssl_tls_audit with auto_starttls")
            return data

        print_success(f"TLS {audit.tls_version} cipher={audit.cipher}")
        cert = audit.certificate or {}
        if cert.get("subject_cn"):
            print_info(f"Subject: {cert.get('subject_cn')}")
        if cert.get("not_after_utc"):
            print_info(f"Expires: {cert.get('not_after_utc')}")
        if audit.risk_level:
            print_info(f"TLS risk: {audit.risk_level} (score={audit.risk_score})")
        for finding in (audit.findings or [])[:8]:
            print_warning(str(finding))

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data