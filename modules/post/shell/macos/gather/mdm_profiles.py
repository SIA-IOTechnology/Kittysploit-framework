#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""List configuration profiles and MDM enrollment details on macOS."""

from kittysploit import *
from lib.post.macos.session import MacosSessionMixin


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS MDM Profiles",
        "description": "Summarize MDM enrollment and list installed configuration profiles",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "mdm", "profiles", "gather"],
        "agent": {
            "risk": "passive",
            "approval_required": False,
            "chain": {
                "suggested_followups": [
                    "post/shell/macos/gather/security_posture",
                    "post/shell/macos/gather/launch_agents_audit",
                ],
            },
        },
    }

    def run(self):
        if not self.mac_require_darwin():
            print_error("Not a Darwin session")
            return False

        print_info("=" * 80)
        enrollment = self.mac_execute("/usr/bin/profiles status -type enrollment 2>/dev/null")
        print_status("MDM enrollment")
        print_info(enrollment.strip() or "(unknown)")

        listing = self.mac_execute("/usr/bin/profiles list -output stdout-xml 2>/dev/null | head -c 8000")
        count = listing.count("<dict>") if listing else 0
        print_status(f"Configuration profiles (approx): {count}")
        if listing:
            print_info(listing.strip()[:2500])

        print_success("MDM profile gather complete")
        return self.module_result(
            success=True,
            data={"enrollment": enrollment.strip(), "profile_xml_excerpt": (listing or "")[:4000]},
        )