#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Tailnet / KittyNet engagement fabric (CLI inventory + mission overlay)."""

from __future__ import annotations

import argparse
import json
import os
import webbrowser
from pathlib import Path
from typing import List, Optional

from core.output_handler import print_error, print_info, print_success, print_table, print_warning
from core.tailnet.asset_import import apply_rhosts_to_module, import_peers_to_assets
from core.tailnet.board_html import write_board_files
from interfaces.command_system.base_command import BaseCommand
from lib.network import kittynet_client
from lib.network.tailnet_service import collect_inventory, filter_peers, rhosts_csv


class TailnetCommand(BaseCommand):
    @property
    def name(self) -> str:
        return "tailnet"

    @property
    def aliases(self) -> List[str]:
        return ["kittynet", "mesh"]

    @property
    def description(self) -> str:
        return "Tailscale peer inventory, mission scope, target import, and HTML board"

    @property
    def usage(self) -> str:
        return (
            "tailnet [status|peers|import|board|mission|kittynet|doctor] "
            "[--json] [--demo] [--online] [--scope] ..."
        )

    @property
    def help_text(self) -> str:
        return f"""
{self.description}

Usage: {self.usage}

Inspect Tailscale peers, filter by mission scope, push targets into the framework,
and render a local HTML board. Live data needs the Tailscale CLI; use --demo otherwise.
KittyNet / KittyRelay Cloud: API key from KittySploit platform account — tailnet kittynet configure --api-key kn_live_…

Subcommands:
    status              Self peer, counts, suggested LHOST, active mission (default)
    peers               Peer table (--online, --tag, --scope, --no-self)
    import              Push peers to agent assets and/or the active module RHOSTS
    board               Write HTML/JSON under ~/.kittysploit/tailnet/reports
    mission list|create|use
                        Local mission overlay (scope tags, TTL)
    kittynet configure|status
                        Optional remote KittyNet API key and connectivity
    doctor              Same as: doctor --only tailnet

Options:
    --json              Machine-readable output
    --demo              Sample inventory when Tailscale is unavailable
    --open              Open the board HTML in a browser (board)

Examples:
    tailnet
    tailnet peers --online --scope
    tailnet import --assets --rhosts --scope --online
    tailnet board --demo --open
    tailnet mission create internal-lab --tags tag:lab
    tailnet kittynet configure --api-key kn_live_xxx
    doctor --only tailnet
        """

    def execute(self, args, **kwargs) -> bool:
        parser = argparse.ArgumentParser(prog="tailnet", add_help=False)
        parser.add_argument("sub", nargs="?", default="status")
        parser.add_argument("rest", nargs="*", default=[])
        parser.add_argument("--json", action="store_true")
        parser.add_argument("--demo", action="store_true")
        parser.add_argument("--online", action="store_true")
        parser.add_argument("--scope", action="store_true")
        parser.add_argument("--no-self", action="store_true")
        parser.add_argument("--tag", default="")
        parser.add_argument("--assets", action="store_true")
        parser.add_argument("--rhosts", action="store_true")
        parser.add_argument("--open", action="store_true")
        parser.add_argument("--api-key", default="")
        parser.add_argument("--base-url", default="")
        parser.add_argument("--name", default="engagement")
        parser.add_argument("--tags", default="tag:lab")
        parser.add_argument("--ttl", type=int, default=72)
        parser.add_argument("--mission-id", default="")
        try:
            ns, unknown = parser.parse_known_args(args or [])
        except SystemExit:
            return True

        sub = str(ns.sub or "status").lower()
        extra = list(ns.rest or []) + list(unknown or [])

        if sub in {"help", "-h", "--help"}:
            print_info(self.help_text)
            return True

        if sub == "doctor":
            from core.doctor import Doctor

            report = Doctor(self.framework).run(["tailnet"])
            if ns.json:
                print(json.dumps(report.to_dict(), indent=2))
            else:
                for row in report.results:
                    if row.category != "tailnet":
                        continue
                    level = {"ok": print_success, "warn": print_warning, "fail": print_error}.get(
                        row.status.value, print_info
                    )
                    level(f"[{row.name}] {row.detail}")
                    if row.hint:
                        print_info(f"  → {row.hint}")
            return True

        if sub == "kittynet":
            return self._kittynet(extra, ns)
        if sub == "mission":
            return self._mission(extra, ns)
        if sub == "board":
            return self._board(ns)
        if sub == "import":
            return self._import(ns)
        if sub == "peers":
            return self._peers(ns)
        return self._status(ns)

    def _inventory(self, ns) -> dict:
        return collect_inventory(demo=bool(ns.demo))

    def _status(self, ns) -> bool:
        inv = self._inventory(ns)
        if ns.json:
            print(json.dumps(inv, indent=2))
            return bool(inv.get("ok"))
        if inv.get("demo") and inv.get("fallback_reason"):
            print_warning(f"Demo / fallback: {inv.get('fallback_reason')}")
        self_node = inv.get("self") or {}
        mission = inv.get("mission") or {}
        print_success("Tailnet inventory")
        print_info(f"  Self: {self_node.get('hostname')} · {self_node.get('primary_ip')}")
        print_info(f"  Peers: {inv.get('online_count')} online / {inv.get('peer_count')} total")
        print_info(f"  Suggested LHOST: {inv.get('suggested_lhost') or '—'}")
        if mission:
            print_info(f"  Mission: {mission.get('name')} ({mission.get('id')})")
        else:
            print_warning("  No KittyNet mission — tailnet mission create <name>")
        kn = inv.get("kittynet") or {}
        if kn.get("saas_configured"):
            print_info("  KittyNet SaaS: configured")
        else:
            print_info("  KittyNet SaaS: local overlay only (optional API key)")
        print_info("  Visual: tailnet board --open")
        return bool(inv.get("ok"))

    def _peers(self, ns) -> bool:
        inv = self._inventory(ns)
        peers = filter_peers(
            inv,
            online_only=bool(ns.online),
            tag=str(ns.tag or ""),
            scope_only=bool(ns.scope),
            exclude_self=bool(ns.no_self),
        )
        if ns.json:
            print(json.dumps({"peers": peers, "mission": inv.get("mission")}, indent=2))
            return True
        rows = []
        for row in peers:
            rows.append([
                row.get("hostname") or "",
                row.get("primary_ip") or "",
                "yes" if row.get("online") else "no",
                "yes" if row.get("in_mission_scope", True) else "no",
                ", ".join(row.get("tags") or []) or "—",
            ])
        print_table(
            ["Host", "Tailscale IP", "Online", "In mission", "Tags"],
            rows,
        )
        return True

    def _import_cmd(self, ns) -> bool:
        return self._import(ns)

    def _import(self, ns) -> bool:
        inv = self._inventory(ns)
        peers = filter_peers(
            inv,
            online_only=bool(ns.online),
            tag=str(ns.tag or ""),
            scope_only=bool(ns.scope),
            exclude_self=True,
        )
        if not peers:
            print_warning("No peers matched filters")
            return False
        do_assets = bool(ns.assets) or not (ns.assets or ns.rhosts)
        do_rhosts = bool(ns.rhosts) or not (ns.assets or ns.rhosts)
        result = {"peers": len(peers)}
        if do_assets:
            imp = import_peers_to_assets(self.framework, peers)
            result["assets"] = imp
            print_success(f"Imported {imp.get('count')} host(s) into agent assets")
        if do_rhosts:
            csv = rhosts_csv(peers)
            if apply_rhosts_to_module(self.framework, csv):
                print_success(f"Set module targets: {csv}")
                result["rhosts"] = csv
            else:
                print_warning("No active module — use <module> then tailnet import --rhosts")
        if ns.json:
            print(json.dumps(result, indent=2))
        return True

    def _board(self, ns) -> bool:
        inv = self._inventory(ns)
        out_dir = Path(os.path.expanduser("~/.kittysploit/tailnet/reports"))
        paths = write_board_files(inv, out_dir)
        print_success(f"Board HTML: {paths['html']}")
        print_info(f"JSON: {paths['json']}")
        if ns.json:
            print(json.dumps({**inv, "board_paths": paths}, indent=2))
        if ns.open:
            try:
                webbrowser.open(Path(paths["html"]).as_uri())
            except Exception:
                print_warning("Could not open browser — open the HTML path manually")
        else:
            print_info("Open with: tailnet board --open")
        return True

    def _mission(self, extra: List[str], ns) -> bool:
        action = (extra[0] if extra else "list").lower()
        if action == "list":
            missions = kittynet_client.load_missions()
            if ns.json:
                print(json.dumps(missions, indent=2))
                return True
            if not missions:
                print_warning("No missions — tailnet mission create <name>")
                return True
            rows = [
                [m.get("id"), m.get("name"), m.get("status"), ", ".join(m.get("scope_tags") or [])]
                for m in missions
            ]
            print_table(["ID", "Name", "Status", "Scope tags"], rows)
            active = kittynet_client.active_mission_id()
            if active:
                print_info(f"Active mission: {active}")
            return True
        if action == "create":
            name = extra[1] if len(extra) > 1 else str(ns.name)
            tags = [t.strip() for t in str(ns.tags).split(",") if t.strip()]
            row = kittynet_client.create_mission(name, scope_tags=tags, ttl_hours=ns.ttl)
            print_success(f"Created mission {row.get('id')}: {row.get('name')}")
            if ns.json:
                print(json.dumps(row, indent=2))
            return True
        if action == "use":
            mid = extra[1] if len(extra) > 1 else str(ns.mission_id)
            if not kittynet_client.mission_by_id(mid):
                print_error(f"Unknown mission: {mid}")
                return False
            kittynet_client.set_active_mission(mid)
            print_success(f"Active mission: {mid}")
            return True
        print_error("Usage: tailnet mission list|create <name>|use <id>")
        return False

    def _kittynet(self, extra: List[str], ns) -> bool:
        action = (extra[0] if extra else "status").lower()
        if action == "configure":
            key = str(ns.api_key or "").strip()
            if not key and len(extra) > 1:
                key = extra[1].strip()
            if not key:
                print_error("Usage: tailnet kittynet configure --api-key <token>")
                return False
            cfg = kittynet_client.load_config()
            cfg["api_key"] = key
            if ns.base_url:
                cfg["base_url"] = ns.base_url.strip()
            kittynet_client.save_config(cfg)
            print_success("KittyNet API key saved to ~/.kittysploit/kittynet/config.json")
            return True
        if action == "status":
            prof = kittynet_client.fetch_saas_profile()
            payload = {
                "configured": kittynet_client.saas_configured(),
                "profile": prof,
                "missions": len(kittynet_client.load_missions()),
                "active_mission": kittynet_client.active_mission_id(),
            }
            if ns.json:
                print(json.dumps(payload, indent=2))
            else:
                print_info(f"SaaS configured: {payload['configured']}")
                print_info(f"Active mission: {payload['active_mission'] or '—'}")
                if prof.get("ok"):
                    print_success("API reachable")
                elif payload["configured"]:
                    print_warning(f"API: {prof.get('error')}")
            return True
        print_error("Usage: tailnet kittynet configure|status")
        return False