#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.ics.constants import ICS_PROTOCOL_PORTS
from lib.protocols.ics.enip_client import browse_enip_tags, enumerate_enip_tags
from lib.protocols.ics.ics_scanner_client import Ics_scanner_client
from lib.protocols.ics.ics_session_mixin import EnipSessionMixin


class Module(Post, Ics_scanner_client, EnipSessionMixin):
    __info__ = {
        "name": "ENIP tag enumeration",
        "description": (
            "EtherNet/IP CIP tag browse (Identity + symbols). Uses active ENIP session "
            "when available; otherwise targets RHOST. Optional pycomm3 on Logix."
        ),
        "author": "KittySploit Team",
        "tags": ["ics", "enip", "cip", "gather", "tags"],
    'agent': {
        'risk': 'active',
        'effects': ['network_probe'],
        'expected_requests': 3,
        'reversible': True,
        'approval_required': False,
        'produces': ['tech_hints'],
        'cost': 1.5,
        'noise': 0.5,
        'value': 1.0,
        'requires':         {'min_endpoints': 0,
         'min_params': 0,
         'tech_hints_any': [],
         'tech_hints_all': [],
         'specializations_any': [],
         'risk_signals_any': [],
         'auth_session': False,
         'capabilities_any': ['ot_assets', 'enip'],
         'capabilities_all': [],
         'confidence_min': {},
         'confidence_min_any': {},
         'endpoint_pattern_any': [],
         'param_any': [],
         'api_surface_ready': False},
        'chain':         {'produces_capabilities': [{'capability': 'ot_assets', 'from_detail': ''}],
         'consumes_capabilities': [],
         'option_bindings': {},
         'suggested_followups': []},
    },
    }

    port = OptPort(ICS_PROTOCOL_PORTS["enip"], "EtherNet/IP port", True)
    max_tags = OptInteger(48, "Maximum symbols to print", False)

    def check(self):
        return bool(self._host()) or bool(str(self.session_id or "").strip())

    def run(self):
        host = self._host()
        if not host and str(self.session_id or "").strip():
            try:
                host = str(self.get_enip_connection_info().get("host") or "")
            except Exception:
                host = ""
        if not host:
            print_error("Target or ENIP session required")
            return False

        report = browse_enip_tags(host, self._port(), self._timeout(), max_tags=int(self.max_tags or 48))
        identity = report.get("identity") or {}
        tags = report.get("tags") or enumerate_enip_tags(host, self._port(), self._timeout())
        if identity:
            vendor = identity.get("vendor_id") or identity.get("product_name") or ""
            if vendor:
                print_info(f"CIP identity: {identity}")

        if not tags:
            print_warning("No ENIP/CIP tags returned")
            return bool(identity)

        backend = report.get("backend", "native")
        print_success(f"Collected {len(tags)} ENIP/CIP symbol(s) ({backend})")
        for tag in tags:
            print_info(f"  {tag}")
        return True
