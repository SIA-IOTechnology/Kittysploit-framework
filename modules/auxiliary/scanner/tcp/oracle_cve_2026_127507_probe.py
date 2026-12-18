#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-127507 — verbose Oracle XDB probe and build-profile derivation."""

import json

from kittysploit import *
from lib.protocols.oracle import OracleXdbBinary, OracleXdbTns
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client


class Module(Auxiliary, Tcp_scanner_client, OracleXdbTns, OracleXdbBinary):
    __info__ = {
        "name": "Oracle CVE-2026-127507 XML DB probe",
        "description": (
            "Verbose fingerprint and vulnerable/fixed signature for CVE-2026-127507; "
            "optional derive_oracle_xdb_profile from a local Oracle ELF binary."
        ),
        "author": ["KittySploit Team"],
        "cve": ["CVE-2026-127507"],
        "references": [
            "https://xint.io/blog/oracle24shell-remote-code-execution",
            "https://github.com/ProbiusOfficial/CVE-2026-127507",
        ],
        "modules": [
            "scanner/tcp/oracle_cve_2026_127507_detect",
            "exploits/linux/tcp/oracle_xmldb_cve_2026_127507_rce",
        ],
        "tags": ["oracle", "xmldb", "tns", "auxiliary", "cve-2026-127507", "probe"],
        "agent": {
            "risk": "intrusive",
            "effects": ["network_probe", "active_exploitation"],
            "expected_requests": 6,
            "reversible": True,
            "approval_required": True,
            "produces": ["tech_hints", "risk_signals", "vuln_proof"],
            "chain": {
                "suggested_followups": [
                    "exploits/linux/tcp/oracle_xmldb_cve_2026_127507_rce",
                ],
            },
        },
    }

    port = OptPort(1521, "Oracle TNS port", True)
    service = OptString("FREEXDB", "XDB service name", False)
    derive_binary = OptString(
        "",
        "Local Oracle binary path for derive_oracle_xdb_profile (ELF64)",
        False,
        advanced=True,
    )
    version = OptString("", "Version id override for profile derivation", False, advanced=True)
    cred_len = OptString(
        "",
        "cred_len override for derivation (hex/int)",
        False,
        advanced=True,
    )
    out_path = OptString("", "Write derived profile JSON to this path", False, advanced=True)

    def run(self):
        derive_path = str(self.derive_binary or "").strip()
        if derive_path:
            try:
                cred = str(self.cred_len or "").strip()
                cred_val = int(cred, 0) if cred else None
                prof = self.oracle_derive_xdb_profile(
                    derive_path,
                    version=str(self.version or "").strip() or None,
                    cred_len=cred_val,
                )
            except (OSError, ValueError) as exc:
                print_error(f"derive_oracle_xdb_profile failed: {exc}")
                return False

            js = json.dumps(prof, indent=2)
            out = str(self.out_path or "").strip()
            if out:
                try:
                    with open(out, "w", encoding="utf-8") as fh:
                        fh.write(js + "\n")
                    print_success(f"Wrote profile to {out}")
                except OSError as exc:
                    print_error(f"Cannot write out_path: {exc}")
                    return False
            for line in js.splitlines():
                print_info(line)
            return True

        service = str(self.service or "FREEXDB").strip() or "FREEXDB"
        if not self.target:
            print_error("No target host configured")
            return False
        if not self.is_tcp_open(host=self.target, port=int(self.port)):
            print_error(f"TCP/{self.port} closed on {self.target}")
            return False

        print_status(f"CVE-2026-127507 probe — {self.target}:{self.port} service={service}")

        def log(msg: str) -> None:
            print_info(msg)

        try:
            rc = self.oracle_xdb_probe_auth(service=service, log=log)
        except Exception as exc:
            print_error(f"probe failed: {exc}")
            return False

        try:
            ver = self.oracle_xdb_fingerprint(service=service)
        except Exception:
            ver = ""
        if ver:
            print_status(f"Oracle build fingerprint (NA): {ver}")

        if rc == 0:
            print_success("Signature: vulnerable-signature")
            self.set_info(
                severity="critical",
                cve="CVE-2026-127507",
                signature="vulnerable-signature",
                version=ver,
            )
            return True
        if rc == 1:
            print_warning("Signature: fixed-signature (patched)")
            self.set_info(
                severity="info",
                cve="CVE-2026-127507",
                signature="fixed-signature",
                version=ver,
            )
            return True

        print_warning("Signature: unknown")
        return False