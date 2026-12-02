#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Linux distribution detection and build-tool probes for post modules."""

from lib.post.file import File


class System(File):
    """Lightweight OS fingerprinting on a remote Linux session."""

    def __init__(self, framework=None):
        """Initialize :class:`File` helpers bound to ``framework``."""
        super().__init__(framework)

    def get_sysinfo(self):
        """Guess distribution family from ``/etc`` layout and ``uname``.

        Returns:
            Dict with at least ``distro`` in
            ``ubuntu``, ``debian``, ``centos``, ``amazon``, ``alpine``, or ``linux``.
        """
        etc_files = self.cmd_exec("ls /etc")
        kernel_version = self.cmd_exec("uname -a")
        system_data = {}
        # Debian
        if "debian" in etc_files:
            if "Ubuntu" in kernel_version:
                system_data["distro"] = "ubuntu"
            else:
                system_data["distro"] = "debian"

        # Amazon / Centos
        elif "system-release" in etc_files:
            version = self.read_file("/etc/system-release")
            if "CentOS" in version:
                system_data["distro"] = "centos"
            else:
                system_data["distro"] = "amazon"

        # Alpine
        elif "alpine-release" in etc_files:
            system_data["distro"] = "alpine"

        else:
            system_data["distro"] = "linux"

        return system_data

    def has_gcc(self):
        """Return whether ``gcc`` is available in the remote PATH.

        Returns:
            ``True`` when :meth:`File.command_exists` finds ``gcc``.
        """
        gcc = self.command_exists("gcc")
        if gcc:
            return True
        return False