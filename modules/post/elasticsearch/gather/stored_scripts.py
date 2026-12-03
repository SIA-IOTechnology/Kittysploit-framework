#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List Elasticsearch stored scripts (cluster state / _scripts API)."""

import json

from kittysploit import *
from lib.protocols.elasticsearch.elasticsearch_client import ElasticsearchClient


class Module(Post, ElasticsearchClient):
    __info__ = {
        "name": "Elasticsearch Stored Scripts",
        "description": "Enumerate painless/groovy stored scripts — useful for privesc triage",
        "author": "KittySploit Team",
        "session_type": SessionType.ELASTICSEARCH,
        "tags": ["elasticsearch", "scripts", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    show_source = OptBool(False, "Print script source bodies", False)
    export_json = OptString("", "Optional loot path", False)

    def run(self):
        conn = self.get_elasticsearch_connection()
        scripts = {}
        try:
            resp = conn.cluster.state(metric="metadata", filter_path="metadata.stored_scripts")
            scripts = (resp or {}).get("metadata", {}).get("stored_scripts") or {}
        except Exception:
            scripts = {}

        if not scripts:
            try:
                resp, _ = conn.transport.perform_request(
                    "GET",
                    "/_cluster/state/metadata",
                    params={"filter_path": "metadata.stored_scripts"},
                )
                if isinstance(resp, dict):
                    scripts = (resp.get("metadata") or {}).get("stored_scripts") or {}
            except Exception as exc:
                print_warning(f"cluster state scripts unavailable: {exc}")

        print_info("=" * 80)
        print_status(f"Stored scripts ({len(scripts)})")
        for name, meta in list(scripts.items())[:50]:
            lang = ""
            if isinstance(meta, dict):
                script = meta.get("script") or meta
                lang = script.get("lang") if isinstance(script, dict) else ""
            print_info(f"  - {name} lang={lang or '?'}")
            if self.show_source and isinstance(meta, dict):
                body = meta.get("script") or meta
                print_info(f"      {json.dumps(body, default=str)[:400]}")

        if self.export_json and scripts:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(scripts, indent=2, default=str), quiet=True)
                print_success(f"Exported -> {self.output_dir_path(relpath)}")

        print_success("Stored script enumeration complete")
        return True