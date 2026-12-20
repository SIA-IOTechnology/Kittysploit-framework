#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from kittysploit import *
from lib.protocols.ics.enip_client import browse_enip_tags
from lib.protocols.ics.ics_session_mixin import EnipSessionMixin


class Module(Post, EnipSessionMixin):
    __info__ = {
        "name": "ENIP CIP tag browser",
        "description": (
            "Read-only EtherNet/IP CIP tag/symbol browse and Identity attributes "
            "(native CIP; optional pycomm3 fallback on Rockwell Logix)."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.ENIP,
        "tags": ["ics", "enip", "cip", "rockwell", "gather", "tags"],
        "agent": {
            "risk": "active",
            "effects": ["network_probe"],
            "expected_requests": 8,
            "reversible": True,
            "approval_required": False,
            "produces": ["tech_hints"],
        },
    }

    max_tags = OptInteger(64, "Maximum tag names to collect", False)
    use_pycomm3 = OptBool(True, "Allow pycomm3 fallback when installed", False)

    def check(self):
        if str(self.session_id or "").strip():
            return True
        return bool(self._opt_value("target") or self._opt_value("rhost"))

    def run(self):
        host = self._opt_value("target") or self._opt_value("rhost")
        if not host:
            try:
                host = self.get_enip_connection_info().get("host")
            except Exception:
                host = ""
        host = str(host or "").strip()
        if not host:
            print_error("Target or ENIP session required")
            return False

        port = int(self._opt_value("port") or self._opt_value("rport") or 44818)
        timeout = float(self._opt_value("timeout") or 5)

        client = None
        try:
            client = self.get_enip_client()
        except Exception:
            client = None

        if client and client.session_active:
            identity = client.get_identity_attributes()
            tags = client.browse_tags(
                max_tags=int(self.max_tags or 64),
                use_pycomm3=bool(self.use_pycomm3),
            )
            backend = "native+session"
        else:
            report = browse_enip_tags(host, port, timeout, max_tags=int(self.max_tags or 64))
            identity = report.get("identity") or {}
            tags = report.get("tags") or []
            backend = report.get("backend") or "native"

        if identity:
            print_success("CIP Identity object")
            for key, value in identity.items():
                print_info(f"  {key}: {value}")

        if not tags:
            print_warning("No CIP tags/symbols returned (target may not be Logix or browse blocked)")
            return bool(identity)

        print_success(f"Collected {len(tags)} tag/symbol name(s) via {backend}")
        for name in tags[: int(self.max_tags or 64)]:
            print_info(f"  {name}")
        return True