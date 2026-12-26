#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""KittyBrowser lab — operator Chromium profile wired to KittyProxy."""

from core.browser_lab.agent_bridge import (
    apply_mission_bundle_to_knowledge_base,
    load_mission_bundle_path,
    seed_url_from_bundle,
)
from core.browser_lab.kittyproxy_bridge import export_mission_bundle, open_url_in_lab
from core.browser_lab.mission_bundle import (
    BUNDLE_VERSION,
    build_mission_bundle,
    load_bundle,
    replay_urls,
    save_bundle,
)
from core.browser_lab.runtime import BrowserLabRuntime, get_lab_paths

__all__ = [
    "BUNDLE_VERSION",
    "BrowserLabRuntime",
    "apply_mission_bundle_to_knowledge_base",
    "build_mission_bundle",
    "export_mission_bundle",
    "get_lab_paths",
    "load_bundle",
    "load_mission_bundle_path",
    "open_url_in_lab",
    "replay_urls",
    "save_bundle",
    "seed_url_from_bundle",
]