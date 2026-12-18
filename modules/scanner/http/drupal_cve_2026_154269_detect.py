#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Detect CVE-2026-154269 Drupal JSON:API insufficient access checks (omitted + optional filter)."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client
from lib.scanner.http.module_result import target_base_url
from modules.auxiliary.admin.http.drupal_cve_2026_154269_probe import (
    TargetError,
    normalize_resource_path,
    run_probe,
)


class Module(Scanner, Http_client):
    __info__ = {
        "name": "Drupal CVE-2026-154269 JSON:API Access Check Detect",
        "description": (
            "Detects CVE-2026-154269 / SA-CORE-2026-020 via JSON:API meta.omitted disclosure "
            "(default) and optional multi-value reference filter oracle when filter_value is set."
        ),
        "author": ["KittySploit Team"],
        "severity": "high",
        "cve": ["CVE-2026-154269"],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-154269",
            "https://www.drupal.org/sa-core-2026-020",
        ],
        "modules": ["auxiliary/admin/http/drupal_cve_2026_154269_probe"],
        "tags": [
            "web",
            "scanner",
            "drupal",
            "jsonapi",
            "disclosure",
            "access-control",
            "unauthenticated",
            "cve-2026-154269",
            "vuln",
        ],
        "agent": {
            "risk": "active",
            "effects": ["network_probe", "active_exploitation"],
            "expected_requests": 8,
            "reversible": True,
            "approval_required": True,
            "produces": ["tech_hints", "risk_signals", "exploit_paths", "vuln_proof"],
            "cost": 1.0,
            "noise": 0.35,
            "value": 1.0,
            "requires": {
                "tech_hints_any": ["drupal"],
                "endpoint_pattern_any": ["/jsonapi/"],
            },
            "chain": {
                "produces_capabilities": [
                    {"capability": "info_disclosure", "from_detail": "JSON:API access gap"},
                ],
                "suggested_followups": [
                    "auxiliary/admin/http/drupal_cve_2026_154269_probe",
                ],
            },
        },
    }

    port = OptPort(80, "Drupal HTTP port", True)
    ssl = OptBool(False, "Use HTTPS", True, advanced=True)
    jsonapi_resource = OptString(
        "node/article",
        "JSON:API collection resource (empty = auto-discover)",
        False,
        advanced=True,
    )
    relationship = OptString("field_tags", "Entity reference field for filter oracle", False, advanced=True)
    filter_property = OptString("name", "Referenced entity property for filter oracle", False, advanced=True)
    filter_value = OptString("", "Optional restricted term/name for filter bypass check", False, advanced=True)
    active_probe = OptBool(True, "Confirm via omitted-link and/or filter oracle", False)

    def _base(self) -> str:
        val = str(self.path or "/").strip() or "/"
        if not val.startswith("/"):
            val = f"/{val}"
        return val.rstrip("/")

    def _path_url(self, suffix: str) -> str:
        base = self._base()
        if not suffix.startswith("/"):
            suffix = f"/{suffix}"
        return f"{base}{suffix}" if base else suffix

    def _discover_resource(self) -> str:
        forced = str(self.jsonapi_resource or "").strip().strip("/")
        if forced:
            return forced
        response = self.http_request(
            method="GET",
            path=self._path_url("/jsonapi"),
            headers={"Accept": "application/vnd.api+json"},
            allow_redirects=True,
            timeout=int(self.timeout or 20),
        )
        if response and int(response.status_code or 0) == 200:
            try:
                links = (response.json() or {}).get("links") or {}
            except Exception:
                links = {}
            for key in links:
                if str(key).startswith("node--"):
                    return str(key).replace("--", "/")
        for candidate in ("node/article", "node/page", "taxonomy_term/tags"):
            probe = self.http_request(
                method="GET",
                path=self._path_url(f"/jsonapi/{candidate}"),
                headers={"Accept": "application/vnd.api+json"},
                allow_redirects=True,
                timeout=int(self.timeout or 20),
            )
            if probe and int(probe.status_code or 0) == 200:
                return candidate
        return ""

    def run(self):
        if not self.target:
            return False
        if not self.http_request(
            method="GET",
            path=self._path_url("/jsonapi"),
            headers={"Accept": "application/vnd.api+json"},
            allow_redirects=True,
            timeout=int(self.timeout or 20),
        ):
            return False

        resource = self._discover_resource()
        if not resource:
            print_status("JSON:API up but no suitable collection resource found")
            return False

        if not self.active_probe:
            self.set_info(
                severity="medium",
                cve="CVE-2026-154269",
                reason=f"Drupal JSON:API reachable ({resource}); active probe disabled",
                path=self._path_url(f"/jsonapi/{resource}"),
            )
            return True

        base_url = (target_base_url(self, path="/") or "").rstrip("/")
        filter_val = str(self.filter_value or "").strip()
        values = [filter_val] if filter_val else None

        try:
            outcome = run_probe(
                base_url,
                resource=resource,
                relationship=str(self.relationship or "field_tags"),
                prop=str(self.filter_property or "name"),
                values=values,
                check_omitted_flag=True,
                timeout=max(float(self.timeout or 10), 1.0),
                insecure=not bool(self.verify_ssl),
            )
        except (TargetError, OSError) as exc:
            print_status("CVE-2026-154269 probe error: %s" % exc)
            return False

        if outcome.filter_proven or outcome.omitted_proven:
            parts = []
            if outcome.filter_proven:
                parts.append("filter bypass on inaccessible reference")
            if outcome.omitted_proven:
                parts.append("meta.omitted disclosed denied resources")
            reason = "CVE-2026-154269: " + "; ".join(parts)
            print_status("CVE-2026-154269 vuln=True")
            self.set_info(
                severity="high",
                reason=reason,
                vulnerable=True,
                cve="CVE-2026-154269",
                path=self._path_url("/jsonapi/%s" % normalize_resource_path(resource)),
                filter_proven=outcome.filter_proven,
                omitted_proven=outcome.omitted_proven,
            )
            return True

        print_status(
            "CVE-2026-154269 not confirmed on %s (omitted=%s, filter=%s)"
            % (resource, outcome.omitted_proven, outcome.filter_proven)
        )
        return False