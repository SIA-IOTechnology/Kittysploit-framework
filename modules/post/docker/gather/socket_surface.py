#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Audit Docker/containerd socket exposure and group membership on a Linux host."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from kittysploit import *
from lib.post.linux.session import LinuxSessionMixin
from lib.post.linux.system import System


_SOCKETS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/containerd/containerd.sock",
    "/run/containerd/containerd.sock",
    "/var/run/cri-dockerd.sock",
)


class Module(Post, System, LinuxSessionMixin):
    __info__ = {
        "name": "Docker Socket Surface",
        "description": (
            "Detect reachable Docker/containerd sockets, permissions, and whether the "
            "session user can access them (docker ps probe)."
        ),
        "platform": Platform.LINUX,
        "author": "KittySploit Team",
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER],
        "tags": ["docker", "containerd", "linux", "gather", "privesc"],
        "agent": {
            "risk": "active",
            "approval_required": True,
            "chain": {
                "suggested_followups": [
                    "post/shell/linux/gather/detect_docker",
                    "post/shell/linux/gather/container_escape_check",
                    "post/shell/linux/gather/k8s_node_surface",
                ],
            },
        },
    }

    run_docker_ps = OptBool(True, "Run docker ps when socket is accessible", False)
    export_json = OptString("", "Optional JSON export", False)

    def _sh(self, cmd: str) -> str:
        try:
            return (self.linux_execute(cmd) or "").strip()
        except Exception:
            return ""

    def run(self):
        print_info("=" * 80)
        print_status("Docker / containerd socket surface")

        id_out = self._sh("id -u; id -Gn 2>/dev/null")
        groups_line = id_out.splitlines()[-1] if id_out else ""
        in_docker_group = "docker" in groups_line.split()

        findings: List[Dict[str, Any]] = []
        for sock in _SOCKETS:
            stat = self._sh(f"stat -c '%a %U:%G' {sock} 2>/dev/null")
            readable = self._sh(f"test -r {sock} && echo yes || echo no")
            writable = self._sh(f"test -w {sock} && echo yes || echo no")
            if stat or readable == "yes" or writable == "yes":
                findings.append(
                    {
                        "path": sock,
                        "stat": stat,
                        "readable": readable,
                        "writable": writable,
                    }
                )

        if findings:
            print_table(
                ["Socket", "Mode", "Readable", "Writable"],
                [(f["path"], f.get("stat", ""), f.get("readable", ""), f.get("writable", "")) for f in findings],
            )
        else:
            print_warning("No standard Docker/containerd sockets found")

        print_info(f"  session groups: {groups_line or 'unknown'}")
        if in_docker_group:
            print_warning("Session user is in the docker group")

        docker_ok = False
        if self.run_docker_ps and any(f.get("writable") == "yes" for f in findings):
            ps = self._sh("docker ps --format '{{.ID}} {{.Image}}' 2>/dev/null | head -n 8")
            if ps:
                docker_ok = True
                print_success("docker ps succeeded:")
                print_info(ps[:1500])
            else:
                print_warning("docker ps failed or binary missing")

        payload = {
            "findings": findings,
            "in_docker_group": in_docker_group,
            "docker_ps_ok": docker_ok,
        }
        if self.export_json:
            path = str(self.export_json).lstrip("/")
            if self.write_out_dir(path, json.dumps(payload, indent=2), quiet=True):
                print_success(f"Exported to {self.output_dir_path(path)}")

        return self.module_result(success=True, data=payload)