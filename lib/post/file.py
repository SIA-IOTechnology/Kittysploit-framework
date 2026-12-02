#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Remote filesystem and session helpers for post-exploitation modules.

``File`` is the base class for many post modules. It resolves the active
KittySploit session (SSH, meterpreter, etc.), detects **windows** vs **linux**,
and runs platform-appropriate shell commands via :meth:`cmd_exec`.
"""

from core.framework.base_module import BaseModule
from core.output_handler import *


class File(BaseModule):
    """Cross-platform file and shell utilities bound to the current post session."""

    def current_session(self, key=None):
        """Return metadata for the module's active session.

        Args:
            key: Optional field name (e.g. ``platform``, ``host``, ``id``).

        Returns:
            Session dict when ``key`` is omitted; a single value when ``key`` is set;
            defaults to ``linux`` platform if the session cannot be resolved.
        """
        # Try to get session from Post module's session_id
        if hasattr(self, "session_id"):
            session_id_value = (
                self.session_id.value if hasattr(self.session_id, "value") else str(self.session_id)
            )
            if session_id_value and self.framework:
                try:
                    # Get session from session_manager
                    if hasattr(self.framework, "session_manager"):
                        session = self.framework.session_manager.get_session(session_id_value)
                        if session:
                            # Build session info dict
                            session_info = {
                                "id": session.id,
                                "host": session.host,
                                "port": session.port,
                                "type": session.session_type,
                                "platform": (
                                    "windows" if "windows" in session.session_type.lower() else "linux"
                                ),
                            }

                            # Try to detect platform from session type or data
                            if session.data:
                                if "platform" in session.data:
                                    session_info["platform"] = session.data["platform"]
                                elif session.session_type == "ssh":
                                    # SSH sessions are typically Linux/Unix
                                    session_info["platform"] = "linux"

                            # If key is provided, return specific value
                            if key:
                                return session_info.get(key, None)

                            return session_info
                except Exception:
                    pass

        # Default fallback
        default_info = {
            "platform": "linux",
            "type": "unknown",
            "id": None,
        }

        if key:
            return default_info.get(key, None)

        return default_info

    def command_exists(self, cmd):
        """Check whether a binary is available in the remote session PATH.

        Args:
            cmd: Executable name (e.g. ``cat``, ``python3``).

        Returns:
            ``True`` if ``where`` / ``command -v`` / ``which`` succeeds.
        """
        try:
            if self.current_session("platform") == "windows":
                result = self.cmd_exec(f"cmd /c where /q {cmd} & if not errorlevel 1 echo true")
                if result and "true" in result:
                    return True
            else:
                checks = [
                    f"command -v {cmd} >/dev/null 2>&1 && echo true",
                    f"which {cmd} >/dev/null 2>&1 && echo true",
                    f"type {cmd} >/dev/null 2>&1 && echo true",
                ]
                for check in checks:
                    result = self.cmd_exec(check)
                    if result and "true" in result:
                        return True
        except Exception:
            pass
        return False

    def read_file(self, filename):
        """Read a remote file and return its textual content.

        Args:
            filename: Absolute or relative path on the target.

        Returns:
            File contents as a string, or ``""`` on error.
        """
        try:
            platform = self.current_session("platform")
            if platform == "windows":
                result = self.cmd_exec(f"type {filename}")
                return result if result else ""

            # For Linux/Unix, try cat command
            if self.command_exists("cat"):
                result = self.cmd_exec(f"cat {filename}")
                return result if result else ""

            # Fallback: try to read file directly
            result = self.cmd_exec(f"cat {filename}")
            return result if result else ""
        except Exception:
            # Return empty string on any error
            return ""

    def write_file(self, data, filename):
        """Write a short string to a remote file (overwrite).

        Args:
            data: Text payload to write.
            filename: Destination path on the target.

        Note:
            Uses platform-specific one-liners; not suitable for large or binary blobs.
        """
        if self.current_session("platform") == "windows":
            self.cmd_exec(f'echo | set /p "{data}" > "{filename}"')
        else:
            self.cmd_exec(f"printf '{data}' > {filename}")

    def upload_file(self, localfile, remotefile):
        """Upload a local file to the remote session (delegates to session mixins).

        Binary upload is implemented in :meth:`lib.post.linux.session.LinuxSessionMixin.linux_upload_file`
        and :meth:`lib.post.windows.session.WindowsSessionMixin.win_upload_file`. Post modules
        must mix in the appropriate session helper; this base method only routes the call.

        FTP and other protocol sessions use their own client mixins
        (e.g. :meth:`lib.protocols.ftp.ftp_client.FTPClientMixin.upload_file`).

        Args:
            localfile: Path on the operator machine.
            remotefile: Destination path on the target.

        Returns:
            ``True`` when the delegated upload succeeds, else ``False``.
        """
        local = str(localfile or "").strip()
        remote = str(remotefile or "").strip()
        if not local or not remote:
            print_error("upload_file requires local and remote paths.")
            return False
        platform = self.current_session("platform")
        if platform == "windows" and hasattr(self, "win_upload_file"):
            return bool(self.win_upload_file(local, remote))
        if platform != "windows" and hasattr(self, "linux_upload_file"):
            return bool(self.linux_upload_file(local, remote))
        if hasattr(self, "linux_upload_file"):
            return bool(self.linux_upload_file(local, remote))
        if hasattr(self, "win_upload_file"):
            return bool(self.win_upload_file(local, remote))
        print_error(
            "upload_file requires LinuxSessionMixin or WindowsSessionMixin on this module."
        )
        return False

    def chmod_x(self, filename):
        """Mark a remote file as executable.

        Args:
            filename: Path on the target.
        """
        if self.current_session("platform") == "windows":
            self.cmd_exec(f'cmd.exe /C attrib +x "{filename}"')
        else:
            self.cmd_exec(f"chmod +x {filename}")

    def file_exist(self, filename):
        """Test whether a regular file exists on the target.

        Args:
            filename: Path to test.

        Returns:
            ``True`` if the file exists.
        """
        if self.current_session("platform") == "windows":
            response = self.cmd_exec(f'cmd.exe /C IF exist "{filename}" ( echo true )')
            if response and response.strip() == "true":
                return True
            return False
        response = self.cmd_exec(f'test -f "{filename}" && echo true')
        if response and response.strip() == "true":
            return True
        return False

    def pwd(self):
        """Return the current working directory on the target.

        Returns:
            Command output from ``cd`` (Windows) or ``pwd`` (Unix).
        """
        if self.current_session("platform") == "windows":
            return self.cmd_exec("cd")
        return self.cmd_exec("pwd")

    def directory(self):
        """List the current directory on the target.

        Returns:
            Command output from ``dir`` or ``ls``.
        """
        if self.current_session("platform") == "windows":
            return self.cmd_exec("dir")
        return self.cmd_exec("ls")

    def file_rm(self, filename):
        """Remove a file or directory tree on the target.

        Args:
            filename: Path to delete.

        Returns:
            Raw shell output from ``rd /s /q`` or ``rm -f``.
        """
        if self.current_session("platform") == "windows":
            return self.cmd_exec(f'rd /s /q "{filename}"')
        return self.cmd_exec(f'rm -f "{filename}"')