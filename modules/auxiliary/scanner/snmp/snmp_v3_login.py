#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SNMPv3 USM credential verification (auth / authPriv)."""

from __future__ import annotations

import itertools
import json
import os
import time
from typing import List, Tuple

from kittysploit import *
from lib.scanner.snmp.client import SnmpScanner, SnmpScannerMixin

DEFAULT_V3_USERS = ["admin", "snmp", "user", "initial", "public"]
DEFAULT_V3_AUTH_KEYS = ["", "authkey", "snmp123", "password", "admin"]


class Module(Auxiliary, SnmpScannerMixin):
    __info__ = {
        "name": "SNMPv3 Credential Spray",
        "description": (
            "Tests SNMPv3 USM username and auth/passphrase combinations by reading sysDescr.0. "
            "Authorized targets only."
        ),
        "author": ["KittySploit Team"],
        "tags": ["auxiliary", "scanner", "udp", "snmp", "v3", "credentials"],
        "agent": {
            "risk": "intrusive",
            "effects": ["credential_spray", "network_probe"],
            "expected_requests": 25,
            "reversible": True,
            "approval_required": True,
            "produces": ["credentials", "risk_signals"],
            "chain": {
                "consumes_capabilities": ["service_identified"],
                "produces_capabilities": [
                    {"capability": "snmp_access", "from_detail": "username"},
                ],
            },
        },
    }

    target = OptString("", "Target hostname or IP", required=True)
    port = OptPort(161, "SNMP UDP port", required=True)
    username = OptString("", "Single SNMPv3 username", False)
    auth_key = OptString("", "Single SNMPv3 auth passphrase", False)
    priv_key = OptString("", "Optional privacy passphrase (authPriv)", False)
    auth_protocol = OptChoice(
        "sha",
        "Authentication protocol",
        required=False,
        choices=["none", "md5", "sha"],
    )
    priv_protocol = OptChoice(
        "aes128",
        "Privacy protocol",
        required=False,
        choices=["none", "des", "aes128"],
    )
    usernames_file = OptFile("", "Usernames file", False)
    auth_keys_file = OptFile("", "Auth passphrases file", False)
    timeout = OptInteger(5, "Timeout in seconds", False, advanced=True)
    delay = OptFloat(0.15, "Delay between attempts", False)
    max_attempts = OptInteger(50, "Max attempts (0 = unlimited)", False)
    stop_on_success = OptBool(True, "Stop after first valid credential", False)
    output_file = OptString("", "Optional JSON output", False)

    def _load_lines(self, path: str, fallback: List[str]) -> List[str]:
        if not path or not os.path.isfile(path):
            return list(fallback)
        lines: List[str] = []
        with open(path, "r", encoding="utf-8", errors="ignore") as fp:
            for raw in fp:
                line = raw.strip()
                if line and not line.startswith("#"):
                    lines.append(line)
        return lines or list(fallback)

    def _attempts(self) -> List[Tuple[str, str, str]]:
        single_user = str(self.username or "").strip()
        if single_user:
            return [
                (
                    single_user,
                    str(self.auth_key or ""),
                    str(self.priv_key or ""),
                )
            ]

        users = self._load_lines(str(self.usernames_file or ""), DEFAULT_V3_USERS)
        auth_keys = self._load_lines(str(self.auth_keys_file or ""), DEFAULT_V3_AUTH_KEYS)
        priv = str(self.priv_key or "")
        pairs = [(u, a, priv) for u, a in itertools.product(users, auth_keys)]
        cap = int(self.max_attempts or 0)
        if cap > 0:
            pairs = pairs[:cap]
        return pairs

    def run(self):
        if not SnmpScanner.available():
            print_error("pysnmp is not available")
            return {"error": "pysnmp_not_installed"}

        host = str(self.target or "").strip()
        if not host:
            print_error("Target is required")
            return {"error": "missing_target"}

        port = int(self.port or 161)
        scanner = SnmpScanner(
            host=host,
            port=port,
            version=3,
            timeout=float(self.timeout or 5),
            auth_protocol=str(self.auth_protocol or "sha"),
            priv_protocol=str(self.priv_protocol or "aes128"),
        )

        findings = []
        for user, auth_key, priv_key in self._attempts():
            ok = scanner.test_v3_credential(
                username=user,
                auth_key=auth_key,
                priv_key=priv_key,
                auth_protocol=str(self.auth_protocol or "sha"),
                priv_protocol=str(self.priv_protocol or "aes128"),
            )
            if ok:
                print_success(f"SNMPv3 credentials work: user={user!r} auth_key={auth_key!r}")
                findings.append(
                    {
                        "username": user,
                        "auth_key": auth_key,
                        "priv_key": priv_key,
                        "auth_protocol": str(self.auth_protocol),
                        "priv_protocol": str(self.priv_protocol),
                    }
                )
                if bool(self.stop_on_success):
                    break
            if float(self.delay or 0) > 0:
                time.sleep(float(self.delay))

        data = {"target": host, "port": port, "findings": findings}
        if not findings:
            print_info("No working SNMPv3 credentials found in this attempt set")
        if self.output_file:
            try:
                with open(str(self.output_file), "w", encoding="utf-8") as fp:
                    json.dump(data, fp, indent=2)
                print_success(f"Results saved to {self.output_file}")
            except Exception as exc:
                print_error(f"Failed to save output: {exc}")
        return data