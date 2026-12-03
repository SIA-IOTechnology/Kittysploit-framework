#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Fingerprint Samba vs Windows on the SMB session target."""

import json

from kittysploit import *
from lib.protocols.smb.smb_probes import check_samba_cve_2017_7494, probe_smb_os_discovery
from lib.protocols.smb.smb_session_mixin import SMBSessionMixin


class Module(Post, SMBSessionMixin):
    __info__ = {
        "name": "SMB Samba Fingerprint",
        "description": (
            "OS/Samba version discovery via negotiate banners and SambaCry "
            "version heuristics (non-intrusive)."
        ),
        "author": "KittySploit Team",
        "platform": Platform.LINUX,
        "session_type": SessionType.SMB,
        "tags": ["smb", "samba", "linux", "gather", "post"],
        "agent": {"risk": "passive", "approval_required": False, "produces": ["tech_hints", "risk_signals"]},
    }

    export_json = OptString("", "Loot JSON", False)

    def run(self):
        info = self.get_smb_connection_info()
        host = str(info.get("host") or self._opt_value("rhost") or "").strip()
        port = int(info.get("port") or 445)
        if not host:
            print_error("SMB host not found")
            return False

        os_info = probe_smb_os_discovery(host, port, timeout=5.0)
        samba = check_samba_cve_2017_7494(host, port, timeout=5.0)
        blob = " ".join(str(os_info.get(k) or "") for k in ("os", "lan_manager", "server"))
        is_samba = "samba" in blob.lower() or "samba" in str(samba.get("samba_version") or "").lower()

        print_info("=" * 80)
        print_status(f"SMB stack on {host}:{port}")
        print_info(f"  detected: {os_info.get('detected')}")
        print_info(f"  os/lm: {os_info.get('os') or os_info.get('lan_manager')}")
        print_info(f"  signing: {os_info.get('signing')}")
        print_info(f"  samba: {is_samba}")
        if samba.get("samba_version"):
            print_info(f"  samba_version: {samba.get('samba_version')}")
            if samba.get("likely_vulnerable"):
                print_warning("SambaCry/CVE-2017-7494 range match — validate in lab")
        if not is_samba:
            print_info("Target does not look like Samba — prefer post/smb/windows/* modules")

        payload = {"host": host, "port": port, "os_discovery": os_info, "samba": samba, "is_samba": is_samba}
        sid = str(getattr(self, "session_id", "") or "").strip()
        if sid and self.framework:
            self.framework.session_manager.update_session_data(sid, {"smb_fingerprint": payload})

        if self.export_json:
            relpath = str(self.export_json).lstrip("/")
            if hasattr(self, "write_out_dir"):
                self.write_out_dir(relpath, json.dumps(payload, indent=2), quiet=True)
        print_success("SMB fingerprint complete")
        return True