#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-163604 — Craft CMS GraphQL unvalidated arguments RCE surface."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.craftcms import Craftcms
from lib.protocols.http.http_client import Http_client

_AFFECTED_MAX_VERSION = (5, 12, 8)


class Module(Scanner, Http_client, Craftcms):
    __info__ = {
        "name": "Craft CMS CVE-2026-163604 GraphQL RCE detect",
        "description": (
            "Fingerprints Craft CMS 5.x <= 5.12.8 and reachable GraphQL API "
            "(CVE-2026-163604 attachBehaviors / relatedToEntries chain)."
        ),
        "author": ["KittySploit Team"],
        "severity": "critical",
        "cve": ["CVE-2026-163604"],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-163604",
        ],
        "tags": ["web", "scanner", "craftcms", "graphql", "rce", "cve-2026-163604"],
        "agent": {
            "risk": "passive",
            "effects": ["network_probe"],
            "expected_requests": 3,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "exploits/http/craftcms_cve_2026_163604_graphql_rce",
                ],
            },
        },
    }

    craft_base_path = OptString("/", "Craft CMS web root path", required=False)
    graphql_path = OptString(
        "/actions/graphql/api",
        "GraphQL endpoint path",
        required=False,
    )

    def run(self):
        fp = self.craft_fingerprint()
        if not fp.get("craft") and not fp.get("version"):
            return False

        version = str(fp.get("version") or "")
        gql_path = self.craft_graphql_path()
        r = self.http_request(
            "POST",
            gql_path,
            headers={"Content-Type": "application/json"},
            data='{"query":"{ __typename }"}',
            allow_redirects=False,
        )
        reachable = bool(r and int(r.status_code or 0) in (200, 400))
        headers = str(r.headers) if r else ""
        if not reachable and "Craft CMS" not in headers:
            return False

        in_range = bool(
            version
            and self.craft_version_tuple(version)[0] == 5
            and self.craft_version_at_most(version, _AFFECTED_MAX_VERSION)
        )
        severity = "critical" if in_range else "high"
        reason = "Craft GraphQL API reachable"
        if version:
            reason += f" (version {version}"
            if in_range:
                reason += ", <= 5.12.8 affected"
            else:
                reason += ", outside 5.x <= 5.12.8"
            reason += ")"

        self.set_info(
            severity=severity,
            cve="CVE-2026-163604",
            reason=reason,
            version=version or "unknown",
            graphql_path=gql_path,
        )
        return True