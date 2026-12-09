#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

from typing import TYPE_CHECKING

from core.doctor import CheckResult, CheckStatus, DoctorReport, _add
from lib.network import kittyrelay_client
from lib.relay.kittymesh import encode_mesh_token, resolve_mesh_settings

if TYPE_CHECKING:
    from core.doctor import Doctor


def check_kittymesh(doctor: "Doctor", report: DoctorReport) -> None:
    _add(
        report,
        CheckResult(
            "kittymesh",
            "kittyrelay_hub",
            CheckStatus.OK,
            "stdlib KittyRelay (kittyrelay / python -m lib.relay)",
            "Start a hub before listeners/multi/kitty_mesh or p2p_relay.",
        ),
    )

    settings, _, _ = resolve_mesh_settings(
        relay_host="127.0.0.1",
        relay_port=9000,
        relay_token="doctor-probe",
    )
    try:
        token = encode_mesh_token(settings)
        if not token.startswith("ks1."):
            raise ValueError("bad prefix")
        _add(
            report,
            CheckResult(
                "kittymesh",
                "mesh_token_codec",
                CheckStatus.OK,
                "ks1 token encode/decode",
                "Listener prints invite token when print_mesh_token is true.",
            ),
        )
    except Exception as exc:
        _add(
            report,
            CheckResult(
                "kittymesh",
                "mesh_token_codec",
                CheckStatus.WARN,
                str(exc),
                "Check lib/relay/kittymesh.py",
            ),
        )

    if kittyrelay_client.saas_configured():
        ep = kittyrelay_client.fetch_relay_endpoint()
        if ep.get("ok"):
            detail = f"{ep.get('host')}:{ep.get('port')} plan={ep.get('plan')}"
            _add(
                report,
                CheckResult(
                    "kittymesh",
                    "relay_cloud",
                    CheckStatus.OK,
                    detail,
                    "Set use_saas true on KittyMesh listener/payload",
                ),
            )
        else:
            _add(
                report,
                CheckResult(
                    "kittymesh",
                    "relay_cloud",
                    CheckStatus.WARN,
                    str(ep.get("error") or "unavailable"),
                    str(ep.get("hint") or "Self-host kittyrelay for now"),
                ),
            )
    else:
        _add(
            report,
            CheckResult(
                "kittymesh",
                "relay_cloud",
                CheckStatus.INFO,
                "KittyRelay Cloud not configured",
                "Get kn_live_… from KittySploit platform account, then tailnet kittynet configure",
            ),
        )