"""Summarize macOS security controls from an existing session."""

import re

from kittysploit import Platform, Post, SessionType, print_error, print_table
from lib.post.macos.session import MacosSessionMixin


_CHECKS = (
    ("FileVault", "/usr/bin/fdesetup status", r"^FileVault is (On|Off)\.", {"on": "enabled", "off": "disabled"}),
    ("Gatekeeper", "/usr/sbin/spctl --status", r"^assessments (enabled|disabled)\b", {}),
    ("System Integrity Protection", "/usr/bin/csrutil status",
     r"^System Integrity Protection status:[ \t]*(enabled|disabled|unknown)([ \t]+\(custom configuration\))?\.",
     {}),
    ("MDM enrollment", "/usr/bin/profiles status -type enrollment",
     r"^MDM enrollment:\s*(Yes|No)\b", {"yes": "enrolled", "no": "not enrolled"}),
    ("Automatic update checks", "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled",
     r"^\s*([01])\s*$", {"1": "configured on", "0": "configured off"}),
)


class Module(Post, MacosSessionMixin):
    __info__ = {
        "name": "macOS Security Posture",
        "description": "Review FileVault, Gatekeeper, SIP, MDM enrollment and the local update-check preference",
        "author": "KittySploit Team",
        "platform": Platform.MACOS,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["macos", "gather", "hardening", "audit"],
    }

    def run(self):
        if not self.mac_require_darwin():
            print_error("Session does not look like macOS")
            return self.module_result(success=False, error="macOS shell required")

        checks = {}
        for name, command, pattern, labels in _CHECKS:
            output = self.mac_execute(f"LC_ALL=C {command} 2>/dev/null")
            match = re.search(pattern, output, re.IGNORECASE | re.MULTILINE)
            if match and match.lastindex == 2:
                state = "custom configuration"
            else:
                state = match.group(1).lower() if match else "unknown"
            checks[name] = labels.get(state, state)

        print_table(["Control", "Observed state"], list(checks.items()))
        return self.module_result(data={"checks": checks})
