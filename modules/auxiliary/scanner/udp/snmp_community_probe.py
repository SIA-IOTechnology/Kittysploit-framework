#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Compatibility path for auxiliary/scanner/snmp/snmp_community_probe."""

from modules.auxiliary.scanner.snmp.snmp_community_probe import Module as SnmpCommunityProbe


class Module(SnmpCommunityProbe):
    TYPE_MODULE = "auxiliary"