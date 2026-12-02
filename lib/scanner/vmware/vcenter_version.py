#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VMware vCenter SOAP version fingerprinting (CVE-2026-59309 / 59310)."""

from __future__ import annotations

import re
from typing import Optional, Tuple

_VCENTER_SOAP = """<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <RetrieveServiceContent xmlns="urn:vim25">
      <_this type="ServiceInstance">ServiceInstance</_this>
    </RetrieveServiceContent>
  </soap:Body>
</soap:Envelope>"""

_VERSION_RE = re.compile(r"<version>([0-9.]+)</version>", re.I)
_BUILD_RE = re.compile(r"<build>([0-9]+)</build>", re.I)


def soap_retrieve_service_content_body() -> str:
    return _VCENTER_SOAP


def parse_vcenter_version(body: str) -> Tuple[Optional[str], Optional[int]]:
    ver_m = _VERSION_RE.search(body or "")
    build_m = _BUILD_RE.search(body or "")
    version = ver_m.group(1) if ver_m else None
    build = int(build_m.group(1)) if build_m else None
    return version, build


def vcenter_cve_2026_593x_vulnerable(version: str, build: Optional[int]) -> bool:
    """Broadcom fixed-build matrix for CVE-2026-59309 / 59310."""
    if not version:
        return False
    if version.startswith("7.0"):
        return True
    if version.startswith("8.0.0") or version.startswith("8.0.1"):
        return True
    if not build:
        return version.startswith(("8.0.2", "8.0.3", "9.0", "9.1"))
    if version.startswith("8.0.2"):
        return build < 25624321
    if version.startswith("8.0.3"):
        return build < 25600417
    if version.startswith("9.0"):
        return build < 25629525
    if version.startswith("9.1"):
        return build < 25629530
    return False