#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Export DNS session buffered output to loot."""

import json

from kittysploit import *
from lib.post.dns.session import DnsSessionMixin


class Module(Post, DnsSessionMixin):
    __info__ = {
        "name": "DNS C2 Export Output",
        "description": "Export listener output buffer for a DNS session to JSON loot",
        "author": "KittySploit Team",
        "session_type": SessionType.DNS,
        "tags": ["dns", "loot", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["loot"]},
    }

    export_json = OptString(
        "dns/session_output.json",
        "Relative path under module output directory",
        False,
    )
    max_lines = OptInteger(500, "Maximum lines to export", False)
    decode_b64 = OptBool(True, "Include decoded field when base64 is detected", False)

    def run(self):
        if not self._dns_session():
            print_error("DNS session not found")
            return False

        info = self.get_dns_channel_info()
        lines = self.dns_get_output_lines(last_n=max(1, int(self.max_lines or 500)))
        records = []
        for line in lines:
            entry = {"raw": line}
            if self.decode_b64:
                decoded = self.dns_decode_output_chunk(line)
                if decoded != line:
                    entry["decoded"] = decoded
            records.append(entry)

        payload = {
            "session": info,
            "line_count": len(records),
            "output": records,
        }
        relpath = str(self.export_json or "dns/session_output.json").lstrip("/")
        if hasattr(self, "write_out_dir") and self.write_out_dir(
            relpath, json.dumps(payload, indent=2), quiet=True
        ):
            print_success(f"Exported to {self.output_dir_path(relpath)}")
        else:
            print_info(json.dumps(payload, indent=2)[:4000])
        return True