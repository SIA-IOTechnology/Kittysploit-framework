#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

from typing import TYPE_CHECKING

from core.doctor import CheckResult, CheckStatus, DoctorReport, _add
from lib.network import kittynet_client, tailnet_cli
from lib.network.tailnet_service import collect_inventory

if TYPE_CHECKING:
    from core.doctor import Doctor


def check_tailnet(doctor: "Doctor", report: DoctorReport) -> None:
    binary = tailnet_cli.tailscale_binary()
    if binary:
        _add(
            report,
            CheckResult(
                "tailnet",
                "tailscale_cli",
                CheckStatus.OK,
                binary,
                "Local Tailscale CLI found.",
            ),
        )
    else:
        _add(
            report,
            CheckResult(
                "tailnet",
                "tailscale_cli",
                CheckStatus.WARN,
                "tailscale not in PATH",
                "Install Tailscale or use: tailnet status --demo",
            ),
        )

    inv = collect_inventory(demo=not bool(binary))
    if inv.get("ok"):
        detail = (
            f"{inv.get('online_count', 0)} online / {inv.get('peer_count', 0)} peers"
            + (" (demo)" if inv.get("demo") else "")
        )
        _add(report, CheckResult("tailnet", "inventory", CheckStatus.OK, detail))
    else:
        _add(
            report,
            CheckResult(
                "tailnet",
                "inventory",
                CheckStatus.WARN,
                str(inv.get("error") or "unavailable"),
                "Run: tailnet board --demo",
            ),
        )

    mission = kittynet_client.active_mission()
    if mission:
        _add(
            report,
            CheckResult(
                "tailnet",
                "kittynet_mission",
                CheckStatus.OK,
                f"{mission.get('name')} ({mission.get('id')})",
            ),
        )
    else:
        _add(
            report,
            CheckResult(
                "tailnet",
                "kittynet_mission",
                CheckStatus.WARN,
                "No active KittyNet mission",
                "Create one: tailnet mission create lab-internal",
            ),
        )

    if kittynet_client.saas_configured():
        prof = kittynet_client.fetch_saas_profile()
        if prof.get("ok"):
            _add(
                report,
                CheckResult(
                    "tailnet",
                    "kittynet_saas",
                    CheckStatus.OK,
                    "API reachable",
                ),
            )
        else:
            _add(
                report,
                CheckResult(
                    "tailnet",
                    "kittynet_saas",
                    CheckStatus.WARN,
                    str(prof.get("error") or "unreachable"),
                    "Check KITTYNET_API_KEY or tailnet kittynet configure",
                ),
            )
    else:
        _add(
            report,
            CheckResult(
                "tailnet",
                "kittynet_saas",
                CheckStatus.WARN,
                "SaaS not configured (local overlay only)",
                "Optional: tailnet kittynet configure --api-key <token>",
            ),
        )

    lhost = str(inv.get("suggested_lhost") or "")
    if lhost:
        _add(
            report,
            CheckResult(
                "tailnet",
                "suggested_lhost",
                CheckStatus.OK,
                lhost,
                "Use for reverse listeners / callback_host in lab.",
            ),
        )