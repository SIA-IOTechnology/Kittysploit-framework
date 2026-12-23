#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KittySploit module mixin wrapping :class:`Host_classifier` (safe with BaseModule)."""

from __future__ import annotations

from core.framework.base_module import BaseModule
from lib.network.host_classifier import Host_classifier


class Host_classifier_mixin(BaseModule, Host_classifier):
    """``class Module(Scanner, Http_client, Host_classifier_mixin):``"""

    pass