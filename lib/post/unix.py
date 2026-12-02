#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Unix-specific post-exploitation helpers built on :class:`lib.post.file.File`."""

from core.framework.base_module import BaseModule
from lib.post.file import File
from core.output_handler import print_error


class Unix(File):
    """POSIX account and passwd-file utilities for Linux/Unix sessions."""

    def __init__(self):
        """Initialize with :class:`File` session helpers."""
        super(File, self).__init__()

    def user_exists(self, user) -> bool:
        """Check whether ``user`` appears in common passwd databases on the target.

        Reads ``/etc/passwd``, ``/etc/security/passwd``, and ``/etc/master.passwd``
        via :meth:`File.read_file` and searches for the username substring.

        Args:
            user: Login name to look for.

        Returns:
            ``True`` if found in any passwd file; otherwise ``False`` and a console error.
        """
        etc_passwd = ["/etc/passwd", "/etc/security/passwd", "/etc/master.passwd"]
        for i in etc_passwd:
            etc_file = self.read_file(i)
            if user in etc_file:
                return True
        print_error("User doesn't exist")
        return False