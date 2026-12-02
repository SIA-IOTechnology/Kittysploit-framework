#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Enumerate AD CS templates and enrollment CAs from an LDAP session (ESC hints)."""

from __future__ import annotations

import json

from kittysploit import *
from lib.protocols.ldap.adcs_helpers import analyze_certificate_template, analyze_enrollment_service
from lib.protocols.ldap.ldap_post_client import LdapPostClient


class Module(Post, LdapPostClient):
    __info__ = {
        "name": "AD CS Template Enumeration",
        "description": (
            "Post-exploitation AD CS survey: certificate templates, enrollment services, "
            "and ESC-style misconfigurations (companion to scanner/ldap/adcs_misconfig_scanner)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.LDAP,
        "tags": ["ad", "ldap", "adcs", "certificate", "esc", "post"],
        "references": ["https://github.com/ly4k/Certipy"],
        "agent": {
            "risk": "intrusive",
            "effects": ["network_probe"],
            "expected_requests": 4,
            "reversible": True,
            "approval_required": True,
            "produces": ["risk_signals", "adcs_misconfig"],
            "chain": {
                "consumes_capabilities": ["ldap_access", "adcs_misconfig"],
                "produces_capabilities": ["adcs_enrollment_url"],
                "suggested_followups": [
                    "post/ldap/manage/request_vulnerable_cert",
                    "post/ldap/shadow_credentials_auto",
                    "post/shell/windows/exploits/cve_2026_26128_smb_relay_privesc",
                    "post/ldap/manage/dcsync_hashes",
                ],
            },
        },
    }

    export_json = OptString("", "Optional JSON export path", False)
    show_enrollment_urls = OptBool(True, "Print CA web enrollment hostnames", False)

    def run(self):
        try:
            self.get_ldap_connection()
            if not self.config_dn:
                print_error("Configuration NC unavailable — bind may be insufficient")
                return False

            findings = []
            templates = self.search(
                "(objectClass=pKICertificateTemplate)",
                [
                    "cn",
                    "name",
                    "msPKI-Certificate-Name-Flag",
                    "msPKI-Enrollment-Flag",
                    "pKIExtendedKeyUsage",
                    "msPKI-RA-Signature",
                ],
                base=self.config_dn,
            )
            for template in templates:
                findings.extend(
                    analyze_certificate_template(
                        template,
                        self.attr_int,
                        self.attr_list,
                        self.attr_str,
                    )
                )

            services = self.search(
                "(objectClass=pKIEnrollmentService)",
                ["cn", "dNSHostName", "cACertificateDN", "flags"],
                base=self.config_dn,
            )
            ca_hosts = []
            for service in services:
                findings.extend(
                    analyze_enrollment_service(service, self.attr_int, self.attr_str)
                )
                host = self.attr_str(service, "dNSHostName")
                if host:
                    ca_hosts.append(host)

            print_info("=" * 80)
            print_status(f"AD CS templates: {len(templates)} | enrollment services: {len(services)}")

            if not findings:
                print_warning("No ESC-style misconfiguration hints")
            else:
                high = [f for f in findings if f.get("severity") == "high"]
                for item in findings[:25]:
                    target = item.get("template") or item.get("service") or ""
                    print_warning(f"[{item.get('esc')}] {item.get('description')} ({target})")
                print_success(f"{len(findings)} finding(s) — {len(high)} high")

            if self.show_enrollment_urls and ca_hosts:
                print_info("-" * 80)
                print_status("CA web enrollment targets (for SMB relay / Certipy)")
                for host in sorted(set(ca_hosts))[:20]:
                    print_info(f"  http://{host}/certsrv/")

            if self.export_json:
                payload = {"findings": findings, "ca_hosts": ca_hosts}
                relpath = str(self.export_json).lstrip("/")
                if self.write_out_dir(relpath, json.dumps(payload, indent=2), quiet=True):
                    print_success(f"Exported to {self.output_dir_path(relpath)}")

            session_id = str(
                self.session_id.value if hasattr(self.session_id, "value") else self.session_id
            )
            if session_id and self.framework and ca_hosts:
                session = self.framework.session_manager.get_session(session_id)
                if session:
                    merged = dict(session.data or {})
                    merged["adcs_ca_hosts"] = ca_hosts
                    session.data = merged

            return self.module_result(
                success=True,
                data={"findings": findings, "ca_hosts": ca_hosts},
            )
        except Exception as exc:
            print_error(f"AD CS enumeration failed: {exc}")
            return False