#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""High-signal getprop fingerprint for Android sessions."""

from kittysploit import *
from lib.post.adb.session import AdbSessionMixin


PROP_KEYS = (
    "ro.product.model",
    "ro.product.brand",
    "ro.product.device",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.debuggable",
    "ro.secure",
    "ro.adb.secure",
    "persist.sys.usb.config",
    "gsm.version.baseband",
)


class Module(Post, AdbSessionMixin):
    __info__ = {
        "name": "ADB Device Fingerprint",
        "description": "Collect key getprop fields for model, patch level, and ADB posture",
        "author": "KittySploit Team",
        "session_type": SessionType.ANDROID,
        "tags": ["android", "adb", "gather", "post"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "produces": ["tech_hints"],
            "chain": {
                "suggested_followups": [
                    "post/adb/security_posture",
                    "post/adb/gather/exported_components",
                ],
            },
        },
    }

    def run(self):
        _device, serial, data = self.adb_device_info()
        print_info("=" * 80)
        print_status("Android device fingerprint")
        if serial:
            print_info(f"  serial: {serial}")
        if data.get("adb_bypass"):
            print_warning(f"  session notes: adb_bypass={data.get('adb_bypass')}")

        for key in PROP_KEYS:
            val = self.adb_getprop(key)
            if val:
                print_info(f"  {key}={val}")

        uname = self.adb_run("uname -a").strip()
        if uname:
            print_info(f"  uname: {uname}")

        print_success("Device fingerprint complete")
        return True