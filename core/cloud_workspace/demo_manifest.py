"""Synthetic team snapshot for local KittyEngage demos (not real targets)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from core.cloud_workspace.types import SYNC_MANIFEST_VERSION, SyncPolicy


def build_demo_team_manifest(*, team_name: str = "mvp-test") -> Dict[str, Any]:
    """Encrypted team manifest with fictional lab assets (10.42/16)."""
    hosts: List[Dict[str, Any]] = [
        {
            "address": "10.42.0.10",
            "hostname": "dc01.engage.lab",
            "os": "Windows",
            "os_version": "Server 2019",
            "status": "up",
        },
        {
            "address": "10.42.0.20",
            "hostname": "app.engage.lab",
            "os": "Linux",
            "os_version": "Ubuntu 22.04",
            "status": "up",
        },
        {
            "address": "10.42.0.30",
            "hostname": "db.engage.lab",
            "os": "Linux",
            "os_version": "Debian 12",
            "status": "up",
        },
        {
            "address": "10.42.0.40",
            "hostname": "jump.engage.lab",
            "os": "Linux",
            "os_version": "Kali",
            "status": "up",
        },
    ]
    vulnerabilities: List[Dict[str, Any]] = [
        {
            "name": "Kerberoastable service account",
            "description": "Demo finding — SPN exposes crackable ticket material.",
            "cve": None,
            "cvss_score": 7.5,
            "risk_level": "high",
            "host_addresses": ["10.42.0.10"],
        },
        {
            "name": "TLS weak cipher suite",
            "description": "Demo finding — legacy ciphers on internal HTTPS.",
            "cve": "CVE-2024-ENGAGE-01",
            "cvss_score": 5.4,
            "risk_level": "medium",
            "host_addresses": ["10.42.0.20"],
        },
        {
            "name": "PostgreSQL minor version drift",
            "description": "Demo finding — patch cadence behind team baseline.",
            "cve": None,
            "cvss_score": 4.0,
            "risk_level": "low",
            "host_addresses": ["10.42.0.30"],
        },
    ]
    notes: List[Dict[str, Any]] = [
        {
            "title": "Team scope",
            "content": f"Synthetic assets for « {team_name} » — replace via pro seed-demo.",
            "category": "general",
        },
    ]
    return {
        "version": SYNC_MANIFEST_VERSION,
        "workspace": {"name": team_name},
        "hosts": hosts,
        "vulnerabilities": vulnerabilities,
        "notes": notes,
        "policy": SyncPolicy().to_dict(),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    }