#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List Elasticsearch ingest pipelines."""

import json

from kittysploit import *
from lib.protocols.elasticsearch.elasticsearch_client import ElasticsearchClient


class Module(Post, ElasticsearchClient):
    __info__ = {
        "name": "Elasticsearch Ingest Pipelines",
        "description": "Enumerate ingest pipelines (script/processor privesc surface)",
        "author": "KittySploit Team",
        "session_type": SessionType.ELASTICSEARCH,
        "tags": ["elasticsearch", "ingest", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["risk_signals"]},
    }

    show_processors = OptBool(False, "Print processor list per pipeline", False)

    def run(self):
        conn = self.get_elasticsearch_connection()
        try:
            resp = conn.ingest.get_pipeline()
        except Exception as exc:
            raise ProcedureError(FailureType.Unknown, f"ingest.get_pipeline failed: {exc}")

        print_info("=" * 80)
        print_status(f"Ingest pipelines ({len(resp)})")
        for name, body in list(resp.items())[:60]:
            procs = (body or {}).get("processors") or []
            print_info(f"  - {name} processors={len(procs)}")
            if self.show_processors and procs:
                print_info(f"      {json.dumps(procs, default=str)[:400]}")

        print_success("Ingest pipeline enumeration complete")
        return True