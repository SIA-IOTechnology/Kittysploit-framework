#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Apache Roller XML-RPC pre-auth deserialization surface (CVE-2026-129448)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_NS = "http://ws.apache.org/xmlrpc/namespaces/extensions"
_PROBE = (
    '<?xml version="1.0"?>'
    f'<methodCall xmlns:ex="{_NS}">'
    "<methodName>blogger.getUsersBlogs</methodName>"
    "<params><param><value>"
    '<ex:serializable>AAAAAA==</ex:serializable>'
    "</value></param></params></methodCall>"
)
_PATHS = ("/roller-services/xmlrpc", "/roller/roller-services/xmlrpc")


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Apache Roller CVE-2026-129448 XML-RPC deserialization detect",
        "description": (
            "Detects CVE-2026-129448: extension-type XML-RPC call yields "
            "methodResponse with invalid stream header (pre-auth deserialize path)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-129448",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-129448",
            "https://roller.apache.org/",
        ],
        "tags": ["web", "scanner", "apache-roller", "deserialization", "cve-2026-129448", "kev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals", "exploit_paths"],
        },
    }

    def _roller_vulnerable_response(self, body: str) -> bool:
        b = body or ""
        return "<methodResponse" in b and "invalid stream header" in b.lower()

    def run(self):
        headers = {"Content-Type": "text/xml"}
        for path in _PATHS:
            r = self.http_request(
                "POST",
                path,
                headers=headers,
                data=_PROBE,
                allow_redirects=False,
            )
            if not r:
                continue
            if self._roller_vulnerable_response(r.text or ""):
                self.set_info(
                    severity="critical",
                    cve="CVE-2026-129448",
                    reason="Apache Roller XML-RPC deserializes extension types pre-auth",
                    path=path,
                    confidence="high",
                )
                return True
        return False