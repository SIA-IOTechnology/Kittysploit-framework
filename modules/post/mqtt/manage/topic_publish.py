#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Publish a test message to an MQTT topic from a broker session."""

from kittysploit import *
from lib.post.mqtt.session import MqttSessionMixin
import json


class Module(Post, MqttSessionMixin):
    __info__ = {
        "name": "MQTT Topic Publish",
        "description": (
            "Publish a lab marker message to a topic (optionally retained). "
            "Use only on brokers you are authorized to test."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.MQTT,
        "tags": ["mqtt", "iot", "manage", "post"],
        "agent": {"risk": "intrusive", "approval_required": True, "effects": ["network_probe"]},
    }

    topic = OptString("kittysploit/lab/probe", "Topic to publish", True)
    payload = OptString('{"probe":"kittysploit"}', "Message payload", False)
    retain = OptBool(False, "Set RETAIN flag", False)
    qos = OptInteger(0, "QoS 0 or 1", False)

    def check(self):
        sid = self._mqtt_sid()
        if sid and self._mqtt_session():
            return True
        host = str(getattr(self.rhost, "value", self.rhost) if hasattr(self, "rhost") else "").strip()
        if host:
            return True
        print_error("MQTT session_id or rhost is required")
        return False

    def run(self):
        if not self.check():
            return False
        info = self.get_mqtt_connection_info()
        client = self.get_mqtt_client()
        topic = str(self.topic or "").strip()
        body = str(self.payload or "")
        qos = min(1, max(0, int(self.qos or 0)))

        print_status(f"Publishing to {info.get('host')}:{info.get('port')} topic={topic}")
        result = client.publish(topic, body, qos=qos, retain=bool(self.retain))
        try:
            result.wait_for_publish(timeout=5)
        except Exception:
            pass
        try:
            client.loop_stop()
            client.disconnect()
        except Exception:
            pass

        print_success(f"Published {len(body)} byte(s) (qos={qos} retain={bool(self.retain)})")
        return True