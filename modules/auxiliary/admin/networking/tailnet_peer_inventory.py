#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Passive tailnet peer inventory via local Tailscale CLI (+ optional KittyNet scope)."""

from kittysploit import *

from lib.network.tailnet_service import collect_inventory, filter_peers, rhosts_csv


class Module(Auxiliary):
    __info__ = {
        "name": "Tailnet Peer Inventory",
        "author": ["KittySploit Team"],
        "description": (
            "Lists Tailscale mesh peers (100.x, DNS, tags). "
            "Optional mission scope filter via KittyNet overlay."
        ),
        "tags": ["networking", "tailnet", "passive", "inventory"],
        "agent": {
            "risk": "passive",
            "effects": ["local_inventory"],
            "reversible": True,
            "approval_required": False,
            "produces": ["endpoints", "tech_hints"],
            "cost": 0.5,
            "noise": 0.0,
            "value": 1.2,
        },
    }

    demo = OptBool(False, "Use demo lab peers when Tailscale is unavailable")
    online_only = OptBool(False, "Only online peers")
    scope_only = OptBool(True, "Only peers matching active KittyNet mission tags")
    exclude_self = OptBool(True, "Exclude local node from output")
    import_rhosts = OptBool(False, "Set RHOSTS on current module from results")
    tag = OptString("", "Optional tag filter (e.g. tag:lab)")

    def run(self):
        inv = collect_inventory(demo=bool(self.demo))
        if not inv.get("ok"):
            print_error(str(inv.get("error") or "inventory failed"))
            return False
        peers = filter_peers(
            inv,
            online_only=bool(self.online_only),
            tag=str(self.tag or ""),
            scope_only=bool(self.scope_only),
            exclude_self=bool(self.exclude_self),
        )
        if not peers:
            print_warning("No peers matched")
            return False
        for row in peers:
            tags = ", ".join(row.get("tags") or []) or "-"
            state = "online" if row.get("online") else "offline"
            print_success(
                f"{row.get('hostname')} {row.get('primary_ip')} [{state}] tags={tags}"
            )
        self.set_info(
            severity="info",
            reason="tailnet_peer_inventory",
            path="tailnet",
            detail={
                "peer_count": len(peers),
                "suggested_lhost": inv.get("suggested_lhost"),
                "mission_id": (inv.get("mission") or {}).get("id"),
            },
        )
        if bool(self.import_rhosts):
            csv = rhosts_csv(peers)
            if hasattr(self, "RHOSTS"):
                self.RHOSTS = csv
            print_info(f"RHOSTS={csv}")
        return True