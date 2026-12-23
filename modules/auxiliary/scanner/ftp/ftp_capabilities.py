#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FTP banner, SYST, and FEAT capability enumeration."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.tcp.tcp_scanner_client import Tcp_scanner_client
from lib.scanner.ftp.detectors import probe_ftp_banner, probe_ftp_feat, probe_ftp_syst


class Module(Auxiliary, Tcp_scanner_client):
    __info__ = {
        "name": "FTP Capabilities Enumeration",
        "description": (
            "Reads the FTP welcome banner, SYST operating hint, and FEAT extensions "
            "(UTF8, TLS, MLST, etc.) without directory listing."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "tcp", "ftp", "enum"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "produces_capabilities": [
                    {"capability": "service_identified", "from_detail": "ftp"},
                ],
                "suggested_followups": [
                    "auxiliary/scanner/ftp/ftp_anonymous_probe",
                    "auxiliary/scanner/ftp/ftp_tls_audit",
                    "auxiliary/scanner/ftp/ftp_enum",
                ],
            },
        },
    }

    port = OptPort(21, "FTP control port", True)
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

        timeout = float(self._timeout())
        banner = probe_ftp_banner(host, port=port, timeout=timeout)
        syst = probe_ftp_syst(host, port=port, timeout=timeout)
        feat = probe_ftp_feat(host, port=port, timeout=timeout)

        features = feat.get("features") or []
        data = {
            "target": host,
            "port": port,
            "banner": banner.get("banner") or feat.get("banner") or syst.get("banner"),
            "product": banner.get("product", ""),
            "syst": syst.get("syst", ""),
            "features": features,
            "tls_advertised": any(
                f in features
                for f in ("AUTH", "TLS", "PROT", "PBSZ", "SSCN")
            ),
            "errors": {
                "banner": banner.get("error", ""),
                "syst": syst.get("error", ""),
                "feat": feat.get("error", ""),
            },
        }

        if not banner.get("detected") and not feat.get("detected"):
            print_error(banner.get("error") or "FTP probe failed")
            return data

        print_success(f"FTP on {host}:{port}")
        if data["banner"]:
            print_info(f"Banner: {str(data['banner'])[:120]}")
        if data["product"]:
            print_info(f"Product hint: {data['product']}")
        if data["syst"]:
            print_info(f"SYST: {data['syst']}")
        if features:
            print_info(f"FEAT ({len(features)}): {', '.join(features[:18])}")
        if data["tls_advertised"]:
            print_info("TLS-related FEAT entries present")

        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data