#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ONLYOFFICE Workspace / Community Server HTTP mixin."""

from __future__ import annotations

from typing import Sequence

from lib.protocols.http.losformatter_mono_gadget import LosFormatterMonoGadget


class Onlyoffice(LosFormatterMonoGadget):
    """ONLYOFFICE fingerprint and ViewState helpers (Mono deployments)."""

    PATCHED_VERSION = "12.9.0"
    PRODUCT_MARKERS: Sequence[str] = (
        "onlyoffice",
        "ONLYOFFICE",
        "/images/onlyoffice_logo/",
        'title="ONLYOFFICE',
    )
    DEFAULT_ASPX_CANDIDATES: Sequence[str] = (
        "/Auth.aspx",
        "/Wizard.aspx",
        "/Default.aspx",
        "/auth.aspx",
    )
    # Valid harmless LosFormatter blob (serialized string); safe for detection probes.
    BENIGN_VIEWSTATE_PROBE_B64 = (
        "/wEBFUNWRS0yMDI2LTE0MjExOS1wcm9iZQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    )

    @classmethod
    def is_onlyoffice_page(cls, body: str) -> bool:
        blob = (body or "").lower()
        return any(m.lower() in blob for m in cls.PRODUCT_MARKERS)

    def probe_onlyoffice_viewstate_mac(
        self,
        forced_path: str = "",
        target_hint: str = "",
    ) -> tuple[bool, str, dict]:
        return self.probe_viewstate_mac(
            self.BENIGN_VIEWSTATE_PROBE_B64,
            forced_path=forced_path,
            target_hint=target_hint,
            candidates=self.DEFAULT_ASPX_CANDIDATES,
            confirm_benign=self.is_onlyoffice_page,
        )