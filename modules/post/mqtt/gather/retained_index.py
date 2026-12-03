#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Index retained MQTT messages across common topic wildcards."""

import json

from kittysploit import *
from lib.post.mqtt.session import MqttSessionMixin


class Module(Post, MqttSessionMixin):
    __info__ = {
        "name": "MQTT Retained Index",
        "description": "Subscribe briefly and list retained messages only",
        "author": "KittySploit Team",
        "session_type": SessionType.MQTT,
        "tags": ["mqtt", "iot", "gather", "retained"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["ot_assets"]},
    }

    topics = OptString("#,$SYS/#", "Subscribe filters", False)
    duration = OptInteger(6, "Listen seconds", False)
    export_json = OptString("", "Loot JSON path", False)

    def check(self):
        if self._mqtt_sid() and self._mqtt_session():
            return True
        if str(getattr(self.rhost, "value", self.rhost) or "").strip():
            return True
        print_error("MQTT session_id or rhost required")
        return False

    def run(self):
        if not self.check():
            return False
        topic_list = [t.strip() for t in str(self.topics or "#").split(",") if t.strip()]
        duration = max(2, int(self.duration or 6))
        messages, _ = self.mqtt_collect_messages(
            topic_list, duration=duration, max_messages=800
        )
        retained = [m for m in messages if m.get("retain")]

        print_info("=" * 80)
        print_status(f"Retained messages: {len(retained)} / {len(messages)} total")
        for i, msg in enumerate(retained[:80], 1):
            payload = str(msg.get("payload") or "")[:200]
            print_info(f"  [{i}] {msg.get('topic')} qos={msg.get('qos')} -> {payload}")

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(retained, indent=2), quiet=True)
                print_success(f"Exported -> {self.output_dir_path(relpath)}")

        return True