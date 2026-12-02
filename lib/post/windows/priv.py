#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Windows privilege and UAC checks via registry and ``whoami``."""

from lib.post.windows.registry import Registry
from core.output_handler import *


class Priv(Registry):
    """Heuristic admin / SYSTEM / UAC probes for legacy post modules."""

    SYSTEM_SID = "S-1-5-18"
    ADMINISTRATORS_SID = "S-1-5-32-544"

    def is_admin(self) -> bool:
        """Return whether the Local Service hive is readable (loose admin indicator)."""
        local_service_key = self.registry_enumkeys(r"HKU\S-1-5-19")
        if local_service_key:
            return True
        return False

    def is_uac_enabled(self) -> bool:
        """Read ``EnableLUA`` from the UAC policy key."""
        enable_lua = self.registry_getvaldata(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA",
        )
        if enable_lua and str(enable_lua).strip() not in ("0x0", "0", ""):
            return True
        return False

    def get_whoami(self):
        """Run ``whoami /groups`` and return stdout unless access is denied.

        Returns:
            Group list text, ``False`` on access denied, or ``False`` when empty.
        """
        whoami = self.cmd_exec("/c whoami /groups")
        if whoami:
            if "Access is denied" in whoami:
                return False
            return whoami
        return False

    def is_in_admin_group(self) -> bool:
        """Return whether ``whoami /groups`` lists the built-in Administrators SID."""
        whoami = self.get_whoami()
        if not whoami:
            return False
        if self.ADMINISTRATORS_SID in whoami:
            return True
        return False

    def is_system(self) -> bool:
        """Heuristic SYSTEM check via ``HKLM\\SAM\\SAM`` readability."""
        rep = self.registry_enumkeys(r"HKLM\SAM\SAM")
        if rep:
            return True
        return False

    def get_uac_level(self):
        """Read ``ConsentPromptBehaviorAdmin`` (UAC consent level)."""
        uac_level = self.registry_getvaldata(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "ConsentPromptBehaviorAdmin",
        )
        if uac_level:
            return uac_level
        return None