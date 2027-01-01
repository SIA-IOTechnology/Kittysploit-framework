#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Broadcom WPS EAP fragment reassembly — safe vulnerability check & survey (WPSplinter)."""

from __future__ import annotations

from kittysploit import *
from lib.protocols.wlan.wlan_client import Wlan_client
from lib.protocols.wlan.wpsplinter import WPSPLINTER_TARGETS
from lib.protocols.wlan.wpsplinter_session import WpsplinterRunContext


class Module(Auxiliary, Wlan_client):
    __info__ = {
        "name": "Broadcom WPS EAP Reassembly Check (WPSplinter)",
        "description": (
            "Non-destructive check for the Broadcom WPS EAP fragment reassembly bounds-check "
            "bypass (declared length 0xFFFF, FRAG_ACK). Mode analyze scans channels 1–13 and "
            "tests each WPS-enabled AP; mode check targets one BSSID/SSID. Lab / authorized only."
        ),
        "author": ["KittySploit Team", "ricardojoserf"],
        "tags": ["scanner", "wlan", "wifi", "wps", "broadcom", "wpsplinter", "802.11"],
        "references": [
            "https://github.com/ricardojoserf/WPSplinter",
        ],
        "attack": {
            "tactics": ["TA0007"],
            "techniques": ["T1040"],
            "prerequisites": ["WPS-enabled AP", "Monitor-mode interface"],
        },
    }

    bssid = OptString("", "Target AP BSSID (check mode)", required=False)
    ssid = OptString("", "Target SSID (used to locate AP if BSSID omitted)", required=False)
    channel = OptInteger(0, "AP channel (0 = auto from beacon scan)", required=False)
    action = OptEnum(["check", "analyze"], "check", "check one AP or analyze all WPS networks", required=False)
    scan_time = OptInteger(2, "Per-channel dwell for analyze mode (seconds)", required=False)
    sta_mac = OptString("", "Client MAC for EAP enrollee (random if empty)", required=False)
    profile = OptEnum(
        list(WPSPLINTER_TARGETS.keys()),
        "mitrastar_gpt2541gnac",
        "Firmware profile (check/analyze only; RCE exploit module uses this for offsets)",
        required=False,
    )

    def check(self):
        if str(self.action) == "check" and not str(self.bssid or "").strip() and not str(self.ssid or "").strip():
            print_error("check mode requires --bssid and/or --ssid")
            return False
        return self.wlan_check_iface()

    def run(self):
        action = str(self.action or "check")
        profile = str(self.profile or "mitrastar_gpt2541gnac")

        if action == "analyze":
            rows = self.wlan_wpsplinter_analyze(
                scan_time=float(max(1, int(self.scan_time or 2))), profile_key=profile
            )
            if not rows:
                print_warning("No access points observed")
                return False
            wps_n = sum(1 for r in rows if r.get("wps"))
            print_info(f"APs: {len(rows)} ({wps_n} WPS)")
            hdr = f"  {'ESSID':<28} {'BSSID':<18} {'CH':>2}  {'WPS':<4} {'WPSplinter'}"
            print_info(hdr)
            print_info("  " + "─" * (len(hdr) - 2))
            for row in rows:
                wps_s = "Yes" if row.get("wps") else "No"
                print_info(
                    f"  {(row.get('essid') or '')[:27]:<28} {row.get('bssid', ''):<18} "
                    f"{int(row.get('channel') or 0):>2}  {wps_s:<4} {row.get('wpsplinter', '--')}"
                )
            vuln = sum(1 for r in rows if r.get("wpsplinter") == "VULNERABLE")
            if vuln:
                print_success(f"{vuln} likely vulnerable AP(s)")
            return bool(vuln)

        sta = self.wlan_wpsplinter_sta_mac(str(self.sta_mac or ""))
        ctx = self.wlan_wpsplinter_resolve_target(
            str(self.bssid or "").strip().lower(),
            str(self.ssid or "").strip(),
            int(self.channel or 0),
            sta,
        )
        if ctx is None:
            print_error("Target AP not found on 2.4 GHz channels")
            return False

        print_info(f"Target {ctx.bssid} ch={ctx.channel} ssid={ctx.essid or ctx.ssid} sta={ctx.sta}")
        result = self.wlan_wpsplinter_check(ctx, profile_key=profile, quiet=False)
        if result == "VULNERABLE":
            print_success("VULNERABLE — FRAG_ACK for declared_len=0xFFFF (bounds-check bypass)")
            return True
        if result == "WPS_BUSY":
            print_warning("WPS registrar busy / session locked — retry later")
            return False
        print_warning(f"Not vulnerable ({result})")
        return False