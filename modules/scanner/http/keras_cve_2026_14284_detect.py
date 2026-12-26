#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CVE-2026-14284 — Keras from_config HTTP API surface detection."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.protocols.http.keras_serving import Keras_from_config


class Module(Scanner, Http_client, Keras_from_config):
    CVE_ID = "CVE-2026-14284"

    __info__ = {
        "name": "Keras from_config RCE Detection (CVE-2026-14284)",
        "description": (
            "Detects exposure to CVE-2026-14284: Keras-serving fingerprints, OpenAPI POST "
            "routes for predict/from_config, and JSON APIs that accept model config "
            "envelopes (read-only GET/OpenAPI plus optional control-config POST)."
        ),
        "author": ["KittySploit Team", "Nxploited"],
        "severity": "critical",
        "cve": [CVE_ID],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-14284",
            "https://github.com/Nxploited/CVE-2026-14284",
        ],
        "tags": ["web", "scanner", "keras", "ml", "deserialization", "cve-2026-14284"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints", "endpoints", "risk_signals"],
            "chain": {
                "suggested_followups": [
                    "exploits/multi/http/keras_cve_2026_14284_rce",
                ],
            },
        },
    }

    api_path = OptString("", "Pinned POST path (empty = discovery only)", False)
    probe_post = OptBool(
        False,
        "POST harmless identity Lambda control config to candidate paths",
        False,
        advanced=True,
    )

    def run(self):
        hints: list[str] = []
        endpoints: list[str] = []

        root = self.http_request("GET", "/", allow_redirects=False)
        root_body = (root.text or "") if root else ""
        if self.body_suggests_keras_api(root_body):
            hints.append("root body mentions keras/from_config")

        openapi_routes = self.keras_openapi_paths()
        if openapi_routes:
            hints.append(f"OpenAPI routes: {', '.join(openapi_routes[:5])}")
            endpoints.extend(openapi_routes[:10])

        for path in self.keras_candidate_paths(discover_openapi=False):
            if path not in endpoints:
                endpoints.append(path)

        post_accepts = False
        if bool(self.probe_post):
            control_b64 = self.lambda_expr_code_b64("lambda x: x")
            control_cfg = self.build_functional_config(control_b64)
            body = self.wrap_envelope("config", control_cfg)
            for path in endpoints[:8]:
                resp = self.keras_post_json(path, body, timeout=int(self.timeout or 12))
                if not resp:
                    continue
                status = int(resp.status_code or 0)
                if status in (200, 201, 202, 400, 422, 500) and self.looks_like_json_api(resp):
                    post_accepts = True
                    hints.append(f"accepts config JSON at {path} (HTTP {status})")
                    break

        if not hints and not endpoints:
            return False

        reason = "; ".join(hints) if hints else f"{len(endpoints)} candidate Keras API path(s)"
        severity = "critical" if post_accepts or openapi_routes else "medium"
        self.set_info(
            severity=severity,
            cve=self.CVE_ID,
            reason=reason,
            endpoints=endpoints[:15],
            confidence="high" if post_accepts else "medium",
        )
        return True