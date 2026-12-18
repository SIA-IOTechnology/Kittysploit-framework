#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Detect CVE-2026-127507 Oracle XML DB pre-auth RCE (Oracle24Shell signature)."""

from kittysploit import *
from lib.protocols.oracle import OracleXdbTns
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client


class Module(Scanner, Tcp_scanner_client, OracleXdbTns):
    __info__ = {
        "name": "Oracle CVE-2026-127507 XML DB RCE Detect",
        "description": (
            "Detects CVE-2026-127507 via Oracle TNS XDB negotiation and the vulnerable vs "
            "fixed Authorization response signature (Oracle24Shell)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": ["CVE-2026-127507"],
        "references": [
            "https://xint.io/blog/oracle24shell-remote-code-execution",
            "https://github.com/ProbiusOfficial/CVE-2026-127507",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-127507",
        ],
        "modules": [
            "exploits/linux/tcp/oracle_xmldb_cve_2026_127507_rce",
            "auxiliary/scanner/tcp/oracle_cve_2026_127507_probe",
        ],
        "tags": [
            "scanner",
            "tcp",
            "oracle",
            "xmldb",
            "tns",
            "rce",
            "unauth",
            "cve-2026-127507",
            "vuln",
        ],
        "agent": {
            "risk": "active",
            "effects": ["network_probe", "active_exploitation"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": True,
            "produces": ["tech_hints", "risk_signals", "exploit_paths", "vuln_proof"],
            "chain": {
                "suggested_followups": [
                    "auxiliary/scanner/tcp/oracle_cve_2026_127507_probe",
                    "exploits/linux/tcp/oracle_xmldb_cve_2026_127507_rce",
                ],
            },
        },
    }

    port = OptPort(1521, "Oracle TNS port", True)
    service = OptString("FREEXDB", "XDB service name", False, advanced=True)
    active_probe = OptBool(True, "Run XDB auth vulnerable/fixed signature probe", False)

    def run(self):
        if not self.target or not self.is_tcp_open(host=self.target, port=int(self.port)):
            return False

        service = str(self.service or "FREEXDB").strip() or "FREEXDB"
        version = ""
        try:
            version = self.oracle_xdb_fingerprint(service=service)
        except Exception as exc:
            print_status(f"Oracle TNS/XDB negotiation failed: {exc}")
            return False

        if not self.active_probe:
            self.set_info(
                severity="info",
                cve="CVE-2026-127507",
                reason="Oracle XDB HTTP presentation reachable",
                version=version,
                service=service,
            )
            return True

        try:
            rc = self.oracle_xdb_probe_auth(service=service)
        except Exception as exc:
            print_status(f"CVE-2026-127507 probe error: {exc}")
            return False

        if rc == 0:
            self.set_info(
                severity="critical",
                cve="CVE-2026-127507",
                reason="vulnerable-signature (CVE-2026-127507 / Oracle24Shell)",
                vulnerable=True,
                version=version,
                service=service,
            )
            return True

        if rc == 1:
            self.set_info(
                severity="info",
                cve="CVE-2026-127507",
                reason="fixed-signature (patched XDB auth handling)",
                vulnerable=False,
                version=version,
                service=service,
            )
            return False

        self.set_info(
            severity="medium",
            cve="CVE-2026-127507",
            reason="unknown signature (TNS/XDB up; probe inconclusive)",
            version=version,
            service=service,
        )
        return False