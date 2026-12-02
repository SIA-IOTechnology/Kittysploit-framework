#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MLflow 3.12–3.16 unauth GenAI scorer deserialization surface (CVE-2026-116692)."""

from __future__ import annotations

import json
import re

from kittysploit import *
from lib.protocols.http.http_client import Http_client

_VERSION_LINE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def _affected_version(raw: str) -> bool:
    m = _VERSION_LINE.match((raw or "").strip())
    if not m:
        return False
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if major != 3:
        return False
    if minor < 12:
        return False
    if minor >= 17:
        return False
    return True


class Module(Scanner, Http_client):
    __info__ = {
        "name": "MLflow CVE-2026-116692 third-party scorer RCE detect",
        "description": (
            "Detects MLflow 3.12.0 through < 3.17.0 with unauthenticated experiment "
            "creation API (prerequisite for third-party scorer deserialization RCE)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": "CVE-2026-116692",
        "references": [
            "https://github.com/mlflow/mlflow/security/advisories/GHSA-26p8-2jq9-3vq9",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-116692",
        ],
        "tags": ["web", "scanner", "mlflow", "deserialization", "cve-2026-116692", "vkev"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 2,
            "reversible": False,
            "approval_required": True,
            "produces": ["risk_signals"],
            "chain": {
                "suggested_followups": ["scanner/http/mlflow_unauth_detect", "scanner/http/mlflow_detect"],
            },
        },
    }

    port = OptPort(5000, "MLflow default port", True)

    def run(self):
        ver = self.http_request("GET", "/version", allow_redirects=False)
        if not ver or int(ver.status_code or 0) != 200:
            return False
        version = (ver.text or "").strip().splitlines()[0].strip()
        if not _affected_version(version):
            return False
        probe_name = f"ks-probe-{version.replace('.', '-')}"[:48]
        create = self.http_request(
            "POST",
            "/api/2.0/mlflow/experiments/create",
            headers={"Content-Type": "application/json"},
            data=json.dumps({"name": probe_name}),
            allow_redirects=False,
        )
        if not create or int(create.status_code or 0) != 200:
            return False
        if "experiment_id" not in (create.text or ""):
            return False
        self.set_info(
            severity="critical",
            cve="CVE-2026-116692",
            reason=f"MLflow {version} allows unauth experiment create (CVE-2026-116692 surface)",
            path="/api/2.0/mlflow/experiments/create",
            confidence="high",
        )
        return True