#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenSign Login panel was discovered."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        'name': 'OpenSign Login Panel - Detect',
        'description': 'OpenSign Login panel was discovered.',
        'author': ['KittySploit Team'],
        'severity': 'info',
        'tags': ['web', 'scanner', 'panel', 'opensign', 'login'],
        'agent': {
            'risk': 'active',
            'effects': ['network_probe'],
            'expected_requests': 2,
            'reversible': True,
            'approval_required': False,
            'produces': ['tech_hints', 'risk_signals', 'endpoints'],
            'cost': 1.0,
            'noise': 0.3,
            'value': 1.0,
            'requires': {
                'min_endpoints': 0,
                'min_params': 0,
                'tech_hints_any': [],
                'tech_hints_all': [],
                'specializations_any': [],
                'risk_signals_any': [],
                'auth_session': False,
                'capabilities_any': [],
                'capabilities_all': [],
                'confidence_min': {},
                'confidence_min_any': {},
                'endpoint_pattern_any': [],
                'param_any': [],
                'api_surface_ready': False,
            },
            'chain': {
                'produces_capabilities': [
                    {
                        'capability': 'admin_surface',
                        'from_detail': '',
                    },
                ],
                'consumes_capabilities': [],
                'option_bindings': {},
                'suggested_followups': [
                    'scanner/http/opensign_cve_2026_160414_detect',
                    'auxiliary/admin/http/opensign_cve_2026_160414_contact_takeover',
                    'auxiliary/scanner/http/login_page_detector',
                ],
            },
        },
        'references': ['https://www.opensignlabs.com/', 'https://github.com/OpenSignLabs/OpenSign'],
    }

    def run(self):
        markers = (
            'OpenSign',
        )
        for path in ('/locales/en/translation.json', '/'):
            r = self.http_request(method="GET", path=path, allow_redirects=False)
            if not r or r.status_code != 200:
                continue
            body = (r.text or "")
            if any(m in body for m in markers):
                self.set_info(
                    severity='info',
                    reason="OpenSign Login Panel detected",
                    path=path,
                )
                return True
        return False

