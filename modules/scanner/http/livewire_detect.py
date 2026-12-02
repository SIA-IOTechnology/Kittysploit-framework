#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Detects the presence of Laravel Livewire, a full-stack framework for Laravel that builds dynamic interfaces."""

from kittysploit import *
from lib.protocols.http.http_client import Http_client


class Module(Scanner, Http_client):
    __info__ = {
        'name': 'Laravel Livewire - Detect',
        'description': 'Detects the presence of Laravel Livewire, a full-stack framework for Laravel that builds dynamic interfaces.',
        'author': ['KittySploit Team'],
        'severity': 'info',
        'tags': ['web', 'scanner', 'technology', 'tech', 'livewire'],
        'agent': {
            'risk': 'active',
            'effects': ['network_probe'],
            'expected_requests': 1,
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
                    'exploits/multi/http/livewire_cve_2025_54068_rce',
                    'scanner/http/livewire_powergrid_cve_2026_65971_detect',
                    'auxiliary/scanner/http/livewire_powergrid_cve_2026_65971_sqli',
                    'auxiliary/scanner/http/login_page_detector',
                ],
            },
        },
        'references': ['https://livewire.laravel.com/'],
    }

    def run(self):
        r = self.http_request(method="GET", path='/', allow_redirects=True)
        if not r or r.status_code != 200:
            return False
        body = r.text or ""
        body_markers = ('wire:id=', 'wire:initial-data=', 'window.livewire_app_url', 'window.livewire_token', 'livewire.js', 'livewire.min.js',)
        if any(m in body for m in body_markers):
            self.set_info(
                severity='info',
                reason="Laravel Livewire detected",
                path='/',
            )
            return True
        return False

