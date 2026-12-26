#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Classic shell implementation for standard sessions
"""

import base64
import os
import subprocess
import shlex
import socket
import select
import threading
import time
import re
import ntpath
from typing import Dict, Any, List, Optional
from .base_shell import BaseShell
from .root_elevate import apply_root_elevate
from core.output_handler import print_info, print_error

_PS_MODE_KEY = "powershell_mode"

class ClassicShell(BaseShell):

    _CMD_MARKER = "__KS_CMD_END__"
    
    def __init__(self, session_id: str, session_type: str = "standard", framework=None):
        super().__init__(session_id, session_type)
        self.framework = framework
        self.connection: Optional[socket.socket] = None
        self.is_windows = False
        self.platform_detected = False
        self._windows_cwd_strategy: Optional[str] = None
        self._identity_synced = False
        self._transport_lock = threading.Lock()
        
        # Initialize environment (will be updated based on detected OS)
        self.environment_vars = {
            'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'HOME': '/home/user',
            'USER': 'user',
            'PWD': '/home/user',
            'SHELL': '/bin/bash'
        }
        self.current_directory = "/home/user"
        
        # Register built-in commands
        self.builtin_commands = {
            'cd': self._cmd_cd,
            'pwd': self._cmd_pwd,
            'ls': self._cmd_ls,
            'dir': self._cmd_dir,  # Windows equivalent of ls
            'whoami': self._cmd_whoami,
            'id': self._cmd_id,
            'echo': self._cmd_echo,
            'env': self._cmd_env,
            'export': self._cmd_export,
            'unset': self._cmd_unset,
            'history': self._cmd_history,
            'clear': self._cmd_clear,
            'help': self._cmd_help,
            'exit': self._cmd_exit
        }
        
        # Initialize connection from framework
        self._initialize_connection()

    def _connection_alive(self) -> bool:
        """Return True when a socket-backed session is still connected."""
        conn = self.connection
        if conn is None:
            return False
        if getattr(conn, "_closed", False):
            return False
        return True

    def _normalize_connection(self) -> None:
        if not self._connection_alive():
            self.connection = None

    def _is_remote_session(self) -> bool:
        """True when this shell is backed by a listener-created session."""
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return False
        session = self.framework.session_manager.get_session(self.session_id)
        if not session:
            return False
        return bool((session.data or {}).get("listener_id"))

    def _disconnect_error(self) -> Dict[str, Any]:
        return {
            "output": "",
            "status": 1,
            "error": "Remote session disconnected; use sessions list or wait for implant reconnect",
            "session_disconnected": True,
        }

    def is_session_available(self) -> bool:
        """Return True when a remote session has a live transport."""
        self._refresh_connection()
        self._normalize_connection()
        return self._connection_alive()

    def ensure_live_connection(self) -> bool:
        return self.is_session_available()

    def _refresh_connection(self) -> None:
        """Re-bind socket from listener when shell was created after a drop/reconnect."""
        if self._connection_alive():
            return
        self.connection = None
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return
        session = self.framework.session_manager.get_session(self.session_id)
        if not session:
            return
        listener_id = (getattr(session, "data", None) or {}).get("listener_id")
        listener = (getattr(self.framework, "active_listeners", None) or {}).get(listener_id)
        if not listener:
            return
        if hasattr(listener, "_session_connections"):
            conn = listener._session_connections.get(self.session_id)
            if conn is not None and not getattr(conn, "_closed", False):
                self.connection = conn
    
    @property
    def shell_name(self) -> str:
        return "classic"
    
    @property
    def prompt_template(self) -> str:
        if self.is_windows:
            if self._powershell_mode_enabled():
                return "PS {directory}> "
            return "{directory}> "
        else:
            return "{username}@{hostname}:{directory}$ " if not self.is_root else "{username}@{hostname}:{directory}# "
    
    def get_prompt(self) -> str:
        if self.is_windows:
            dir_display = self._normalize_windows_path_for_prompt(self.current_directory)
            return self.prompt_template.format(directory=dir_display)
        else:
            # Remove any trailing > or >> for Unix as well
            dir_display = self.current_directory.rstrip('>').rstrip()
            return self.prompt_template.format(
                username=self.username,
                hostname=self.hostname,
                directory=dir_display
            )

    def _session_data(self) -> dict:
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return {}
        session = self.framework.session_manager.get_session(self.session_id)
        if not session:
            return {}
        data = getattr(session, "data", None)
        if not isinstance(data, dict):
            return {}
        return data

    def _powershell_mode_enabled(self) -> bool:
        """True when operator enabled cmd→PowerShell wrapping on this session."""
        data = self._session_data()
        return bool(data.get(_PS_MODE_KEY)) or bool(data.get("shell_flavor") == "powershell")

    def set_powershell_mode(self, enabled: bool) -> bool:
        """Persist PowerShell wrapping flag on the framework session."""
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return False
        session = self.framework.session_manager.get_session(self.session_id)
        if not session:
            return False
        if not isinstance(session.data, dict):
            session.data = {}
        session.data[_PS_MODE_KEY] = bool(enabled)
        if enabled:
            session.data["shell_flavor"] = "powershell"
        elif session.data.get("shell_flavor") == "powershell":
            session.data.pop("shell_flavor", None)
        return True

    @staticmethod
    def _wrap_as_powershell(command: str) -> str:
        """One-shot PowerShell via EncodedCommand (safe quoting from cmd)."""
        encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
        return f"powershell -NoP -NonI -EncodedCommand {encoded}"
    
    def _get_windows_drive(self) -> str:
        m = re.match(r'^\s*([A-Za-z]:)\\', str(self.current_directory or ""))
        return (m.group(1) if m else "C:")

    def _strip_powershell_prompt_prefix(self, s: str) -> str:
        if not s:
            return s
        out = s.strip()
        # Remove repeated "PS " prefixes (e.g. "PS PS C:\...>")
        while re.match(r'^\s*PS\s+', out, flags=re.IGNORECASE):
            out = re.sub(r'^\s*PS\s+', '', out, flags=re.IGNORECASE).lstrip()
        return out

    def _normalize_windows_path(self, raw: str) -> str:
        """
        Normalize Windows path strings coming from remote output:
        - strips 'PS ' prefixes and trailing prompt markers (> / >>)
        - removes PowerShell provider prefixes
        - ensures a drive letter (defaults to current drive)
        """
        if raw is None:
            return ""

        s = self._strip_powershell_prompt_prefix(str(raw))

        # Remove trailing prompt markers: ">", ">>"
        s = re.sub(r'\s*>{1,2}\s*$', '', s).strip()

        # Remove provider prefix like: Microsoft.PowerShell.Core\FileSystem::C:\Users\...
        if "::" in s:
            s = s.split("::", 1)[1].strip()

        # Handle "Path : C:\..." formats
        m_path = re.match(r'(?i)^\s*path\s*:?\s*(.+)$', s)
        if m_path:
            s = m_path.group(1).strip()

        # Convert forward slashes to backslashes for normalization
        s = s.replace("/", "\\")

        # Ensure drive letter
        if re.match(r'^[A-Za-z]:\\', s):
            return ntpath.normpath(s)
        if s.startswith("\\"):
            return ntpath.normpath(self._get_windows_drive() + s)

        # If it's relative, join with current directory
        base = str(self.current_directory or (self._get_windows_drive() + "\\"))
        base = self._strip_powershell_prompt_prefix(base)
        base = re.sub(r'\s*>{1,2}\s*$', '', base).replace("/", "\\")
        if not re.match(r'^[A-Za-z]:\\', base):
            base = self._get_windows_drive() + "\\" + base.lstrip("\\")

        return ntpath.normpath(ntpath.join(base, s))

    def _normalize_windows_path_for_prompt(self, raw: str) -> str:
        """Normalize and ensure we never end up with 'PS PS ...' in prompt. Use C:\\Users\\user when raw is Unix-style."""
        if not raw or (str(raw).startswith('/') and ':\\' not in str(raw)):
            return self._get_windows_drive() + "\\Users\\user"
        path = self._normalize_windows_path(raw)
        if not path or (path.startswith('/') and ':\\' not in path):
            return self._get_windows_drive() + "\\Users\\user"
        return path

    def _set_current_directory(self, raw: str):
        if self.is_windows:
            self.current_directory = self._normalize_windows_path(raw)
        else:
            self.current_directory = str(raw).strip()

    def _extract_windows_path_from_cd_result(self, raw: str) -> Optional[str]:
        """From 'cd' command output (may contain C:\\path>cd or C:\\path>), extract the path only."""
        if not raw or raw.strip().startswith('cd:'):
            return None
        for line in raw.split('\n'):
            line = line.strip()
            # CMD prompt line: "C:\path>" or "C:\path>command"
            m = re.match(r'^([A-Za-z]:\\[^>]*)\s*>', line)
            if m:
                return m.group(1).strip().rstrip('\\') or m.group(1).strip()
            # Plain path line: "C:\path"
            if re.match(r'^[A-Za-z]:\\', line) and '>' not in line:
                return line.rstrip('\\')
        return None

    def _clean_path(self, raw: str) -> str:
        """Normalize raw path output coming from remote shells."""
        if not raw:
            return ""

        if self.is_windows:
            # Reject lines that look like CMD/PowerShell error messages (e.g. ".Path était inattendu")
            error_terms = [
                "cannot find path", "error", "denied", "not found",
                "inattendu", "unexpected", "is not recognized", "n'est pas reconnu",
                "était", "was unexpected", ".path", "path tait",
            ]
            lines = [line.strip() for line in str(raw).splitlines() if line.strip()]
            candidates: List[str] = []
            for line in lines:
                lower = line.lower()
                if lower in {"path", "location", "current location"}:
                    continue
                if lower.startswith("path :"):
                    line = line.split(":", 1)[1].strip()
                    lower = line.lower()
                if re.match(r"^-+$", line):
                    continue
                if any(term in lower for term in error_terms):
                    continue
                # Must look like a Windows path (e.g. C:\ or D:\)
                if not re.match(r"^[A-Za-z]:\\", line):
                    continue
                candidates.append(line)

            for line in reversed(candidates):
                normalized = self._normalize_windows_path(line)
                if normalized:
                    return normalized
            return ""

        lines = [line.strip() for line in str(raw).splitlines() if line.strip()]
        for line in reversed(lines):
            if not line.startswith("/"):
                continue
            lower = line.lower()
            if ";" in line or "echo" in lower or self._CMD_MARKER in line:
                continue
            return os.path.normpath(line)
        return ""

    def _looks_like_remote_prompt_line(self, line: str) -> bool:
        """Return True when a line is just a remote shell prompt."""
        if not line:
            return False
        # Remove ANSI/OSC control sequences and normalize whitespace/control chars.
        cleaned = str(line)
        cleaned = re.sub(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '', cleaned)  # OSC
        cleaned = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', cleaned)  # CSI
        cleaned = cleaned.replace('\r', '').replace('\x00', '').replace('\x07', '')
        line_stripped = cleaned.strip()
        if not line_stripped:
            return False

        # PowerShell/CMD prompt variants: "PS C:\path>" or "C:\path>"
        if re.match(r'^\s*(?:PS\s+)+[A-Za-z]:\\.*>{1,2}\s*$', line_stripped, re.IGNORECASE):
            return True
        if re.match(r'^\s*[A-Za-z]:\\.*>\s*$', line_stripped):
            return True

        # Unix prompt variants: "user@host:/path$" / "#"
        unix_prompt_pattern = r'^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\n]*[#$]\s*$'
        if re.match(unix_prompt_pattern, line_stripped):
            return True

        # zsh/oh-my-zsh style prompts can include a trailing ">" marker.
        if re.match(r'^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\n]*[#$]\s*>\s*$', line_stripped):
            return True

        # Some payloads prepend virtualenv-like context e.g. "(venv) user@host:~$"
        if re.match(r'^\([^)]+\)\s+[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\n]*[#$]\s*$', line_stripped):
            return True

        return False

    def _looks_like_wrapped_command_echo(self, line: str, command: str) -> bool:
        if not line:
            return False
        line_stripped = line.strip()
        if self._CMD_MARKER in line_stripped:
            return True
        cmd = (command or "").strip()
        if not cmd:
            return False
        wrapped = self._wrap_unix_command(cmd)
        if wrapped in line_stripped:
            return True
        if f"({cmd})" in line_stripped and "printf" in line_stripped:
            return True
        if re.search(r'[#$]\s*\(', line_stripped) and cmd in line_stripped:
            return True
        return False

    def _reset_socket_timeout(self) -> None:
        conn = self.connection
        if conn is None:
            return
        try:
            conn.settimeout(None)
        except Exception:
            pass

    def _drain_pending_output(self, timeout: float = 0.4) -> None:
        """Discard unread bytes (interactive shell prompts) before framed commands."""
        if not self.connection:
            return
        deadline = time.time() + max(0.05, float(timeout))
        try:
            self.connection.settimeout(0.1)
            while self.connection and time.time() < deadline:
                try:
                    chunk = self.connection.recv(4096)
                    if not chunk:
                        if self._session_websocket_line_mode():
                            break
                        self.connection = None
                        break
                except (TimeoutError, socket.timeout):
                    break
        finally:
            self._reset_socket_timeout()

    def _first_response_line(self, raw: Optional[str]) -> str:
        if not raw:
            return ""
        for line in raw.splitlines():
            line = line.strip()
            if not line or self._CMD_MARKER in line:
                continue
            if self._looks_like_remote_prompt_line(line):
                continue
            return line
        return ""

    def _mark_session_flag(self, key: str, value: Any) -> None:
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return
        session = self.framework.session_manager.get_session(self.session_id)
        if not session:
            return
        if not isinstance(session.data, dict):
            session.data = {}
        session.data[key] = value

    def _detect_live_pty_banner(self) -> bool:
        """True when the remote payload already advertised KSPTY1 on the socket."""
        try:
            from lib.shell.pty_runtime import PTY_MAGIC
        except Exception:
            return False
        peek = self._peek_socket_prefix(len(PTY_MAGIC) + 8)
        if peek.startswith(PTY_MAGIC):
            self._mark_session_flag("pty_mode", True)
            self._mark_session_flag("stager_line_mode", False)
            return True
        return False

    def _sync_remote_identity(self) -> bool:
        """Populate prompt fields from the remote host (stager / line-mode shells)."""
        if not self.connection or getattr(self, "_identity_synced", False):
            return bool(getattr(self, "_identity_synced", False))

        # Never run line-mode whoami against a pending PTY banner — that consumes
        # KSPTY1 as the username and then every command times out waiting for markers.
        if self._detect_live_pty_banner() or self._session_pty_mode():
            self._identity_synced = True
            return True

        user = self._first_response_line(self._send_command_raw("whoami", timeout=3.0))
        host = self._first_response_line(self._send_command_raw("hostname", timeout=3.0))
        cwd_raw = self._send_command_raw("pwd", timeout=3.0)
        cwd = self._clean_path(cwd_raw) if cwd_raw else ""

        # Reject PTY magic / noise mistaken for identity.
        junk_names = {"kspty1", "kspty", "__ks_cmd_end__"}
        if user and user.lower() in junk_names:
            user = ""
        if host and host.lower() in junk_names:
            host = ""

        if user and " " not in user and "/" not in user:
            self.username = user
            self.is_root = user == "root"
        if host and " " not in host and "/" not in host and host != user:
            self.hostname = host
        if cwd and cwd.startswith("/") and ";" not in cwd and "echo" not in cwd.lower():
            self.current_directory = cwd

        synced = bool(self.username and self.username != "user")
        if synced:
            self.is_windows = False
            self.platform_detected = True
            self._identity_synced = True
        return synced

    def _session_websocket_line_mode(self) -> bool:
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return False
        session = self.framework.session_manager.get_session(self.session_id)
        if not session:
            return False
        data = getattr(session, "data", None)
        if not isinstance(data, dict):
            data = {}
        st = str(
            data.get("session_type")
            or getattr(session, "session_type", "")
            or ""
        ).lower()
        if st == "websocket":
            return True
        if str(data.get("protocol") or "").lower() == "websocket":
            return True
        return bool(data.get("websocket_line_mode"))

    def _sync_websocket_windows_prompt(self) -> None:
        """Align ClassicShell prompt with the agent's real CMD working directory."""
        if not self.connection or not self._connection_alive():
            return
        self.is_windows = True
        self.platform_detected = True
        self.hostname = "localhost"
        remote_cwd = self._fetch_remote_cwd(timeout=15.0)
        if remote_cwd:
            self._set_current_directory(remote_cwd)
        who = self._first_response_line(self._send_command_raw("whoami", timeout=10.0))
        if who:
            if "\\" in who:
                self.username = who.split("\\")[-1].strip() or self.username
            elif "/" not in who and " " not in who:
                self.username = who

    def _prime_websocket_shell(self) -> None:
        """Light platform hint for ws_agent (one frame per command/response)."""
        if not self.connection or not self._connection_alive():
            return
        ver = self._send_command_raw("ver", timeout=5.0)
        if ver and "windows" in ver.lower():
            self.is_windows = True
            self.platform_detected = True
            self.hostname = "localhost"
            cd = self._send_command_raw("cd", timeout=3.0)
            if cd:
                path = self._extract_windows_path_from_cd_result(cd.strip())
                if path:
                    self._set_current_directory(path)
            who = self._first_response_line(self._send_command_raw("whoami", timeout=4.0))
            if who and "\\" in who:
                self.username = who.split("\\")[-1].strip()
            return
        uname = self._first_response_line(self._send_command_raw("uname -s", timeout=3.0))
        if uname:
            self.is_windows = False
            self.platform_detected = True
            pwd = self._clean_path(self._send_command_raw("pwd", timeout=3.0) or "")
            if pwd:
                self.current_directory = pwd

    def prepare_interactive_session(self) -> bool:
        """Drain noise and sync remote prompt metadata before operator input."""
        self._refresh_connection()
        self._normalize_connection()
        if not self._connection_alive():
            return False
        if self._detect_live_pty_banner() or self._session_pty_mode():
            self._identity_synced = True
            return True
        if self._session_websocket_line_mode():
            try:
                from lib.c2.websocket_diagnostics import log_websocket_event

                log_websocket_event(
                    "classic_interact_prepare_start",
                    session_id=self.session_id,
                )
            except Exception:
                pass
            self._drain_pending_output(0.5)
            session = self.framework.session_manager.get_session(self.session_id)
            pdata = getattr(session, "data", None) if session else None
            if isinstance(pdata, dict) and str(pdata.get("platform") or "").lower() == "windows":
                self._sync_websocket_windows_prompt()
            elif not self.platform_detected:
                self._prime_websocket_shell()
            self._identity_synced = True
            try:
                from lib.c2.websocket_diagnostics import log_websocket_event

                log_websocket_event(
                    "classic_interact_prepare_done",
                    session_id=self.session_id,
                    detail=f"is_windows={self.is_windows}",
                )
            except Exception:
                pass
            return self._connection_alive()
        if self._sync_remote_identity():
            return True
        time.sleep(0.1)
        return self._sync_remote_identity()

    def _fetch_remote_cwd(self, timeout: float = 2.0) -> Optional[str]:
        """Try multiple commands to retrieve the remote current directory."""
        if not self.connection:
            return None

        commands: List[str]
        if self.is_windows:
            # Try "cd" first: works in CMD and PowerShell; our Zig/CMD payload only has cmd.exe
            base_cmds = [
                'cd',
                '(Get-Location -ErrorAction SilentlyContinue).Path',
                '(Get-Location).Path',
                'Get-Location | Select-Object -ExpandProperty Path',
                'Get-Location',
                'pwd',
            ]
            preferred = [self._windows_cwd_strategy] if self._windows_cwd_strategy else []
            commands = [cmd for cmd in preferred if cmd] + [cmd for cmd in base_cmds if cmd not in preferred]
        else:
            commands = ['pwd']

        for cmd in commands:
            result = self._send_command_raw(cmd, timeout=timeout)
            if not result:
                continue
            cleaned = self._clean_path(result)
            if cleaned:
                if self.is_windows:
                    self._windows_cwd_strategy = cmd
                return cleaned

        if self.is_windows:
            self._windows_cwd_strategy = None
        return None

    def _looks_like_unix_target(self) -> bool:
        """Best-effort check to avoid false Windows detection on Unix targets."""
        if not self.connection:
            return False
        try:
            uname_result = self._send_command_raw('uname -s', timeout=1.5)
            if uname_result:
                uname_lower = uname_result.strip().lower()
                if any(x in uname_lower for x in ('linux', 'darwin', 'freebsd', 'openbsd', 'netbsd')):
                    return True

            pwd_result = self._send_command_raw('pwd', timeout=1.5)
            if pwd_result:
                cleaned = pwd_result.strip()
                # Typical Unix absolute path; excludes "C:\..." style paths.
                if cleaned.startswith('/') and ':\\' not in cleaned:
                    return True
        except Exception:
            return False
        return False

    def _looks_like_windows_target(self) -> bool:
        """Best-effort check to confirm Windows before enabling Windows shell mode."""
        if not self.connection:
            return False
        try:
            os_result = self._send_command_raw('echo %OS%', timeout=1.5)
            if os_result:
                os_lower = os_result.strip().lower()
                if 'windows' in os_lower or 'windows_nt' in os_lower:
                    return True

            ver_result = self._send_command_raw('ver', timeout=1.5)
            if ver_result:
                ver_lower = ver_result.strip().lower()
                if 'microsoft windows' in ver_lower or 'windows' in ver_lower:
                    return True
        except Exception:
            return False
        return False
    
    def _initialize_connection(self):
        if not self.framework:
            return
        
        try:
            # Get session from framework
            if hasattr(self.framework, 'session_manager'):
                session = self.framework.session_manager.get_session(self.session_id)
                if session:
                    # Try to get connection from listener
                    listener_id = session.data.get('listener_id') if hasattr(session, 'data') else None
                    if listener_id and hasattr(self.framework, 'active_listeners'):
                        listener = self.framework.active_listeners.get(listener_id)
                        if listener:
                            # Check _session_connections first
                            if hasattr(listener, '_session_connections') and self.session_id in listener._session_connections:
                                self.connection = listener._session_connections[self.session_id]
                            # Also check connections dict
                            elif hasattr(listener, 'connections'):
                                conn_id = f"{session.host}:{session.port}"
                                if conn_id in listener.connections:
                                    self.connection = listener.connections[conn_id]
                    
                    # If still no connection, try to get from session data
                    if not self.connection and hasattr(session, 'data'):
                        # Connection might be stored directly in session data
                        # (though it's usually filtered out for serialization)
                        pass
                    
                    # Use platform from session (set by listener from payload) to avoid sending detection commands
                    if self.connection and hasattr(session, 'data') and session.data.get('platform'):
                        pl = session.data['platform']
                        pl_normalized = pl.lower().strip() if isinstance(pl, str) else str(pl).lower().strip()
                        if pl_normalized == 'windows':
                            self.is_windows = True
                            self.platform_detected = True
                            self.hostname = "localhost"
                            self.environment_vars = {
                                'PATH': 'C:\\Windows\\System32;C:\\Windows',
                                'USERPROFILE': 'C:\\Users\\user',
                                'USERNAME': 'user',
                                'PWD': 'C:\\Windows\\System32',
                                'COMSPEC': 'C:\\Windows\\System32\\cmd.exe'
                            }
                            # WebSocket: sync real cwd at interact (prepare), not at shell create.
                            if self._session_websocket_line_mode():
                                self._set_current_directory("C:\\Windows\\System32")
                            else:
                                remote_cwd = self._fetch_remote_cwd()
                                if remote_cwd:
                                    self._set_current_directory(remote_cwd)
                                else:
                                    self._set_current_directory("C:\\Windows\\System32")
                        elif pl_normalized in {'linux', 'unix', 'darwin', 'macos', 'android', 'ios'}:
                            self.is_windows = False
                            self.platform_detected = True
                            self.hostname = "localhost"
                    # Platform detection is deferred to the first execute_command() call
                    # so we do not spam the implant before the interactive shell attaches.
                    self._normalize_connection()
        except Exception as e:
            print_error(f"Error initializing connection: {e}")
    
    def _detect_platform(self):
        """Detect the remote operating system"""
        if self.platform_detected or not self.connection:
            return
        
        try:
            # Prefer a single lightweight probe for Unix-like targets first.
            uname_result = self._send_command_raw('uname -s', timeout=2)
            if uname_result:
                uname_lower = uname_result.strip().lower()
                if any(token in uname_lower for token in ('linux', 'darwin', 'freebsd', 'openbsd', 'netbsd')):
                    self.is_windows = False
                    self.platform_detected = True
                    pwd_result = self._send_command_raw('pwd', timeout=2)
                    if pwd_result:
                        cleaned = self._clean_path(pwd_result)
                        if cleaned:
                            self.current_directory = cleaned
                    return

            # Try multiple detection methods for Windows
            # Method 1: Try 'cd' command on Windows (returns current directory)
            result = self._send_command_raw('cd', timeout=2)
            
            if result:
                result_clean = result.strip()
                # Check for Windows path indicators (C:\, D:\, etc.)
                if ':\\' in result_clean or (len(result_clean) > 1 and result_clean[1] == ':'):
                    # Some payloads prepend a fake "PS C:\...>" prompt while executing on Linux.
                    # Confirm it's really Windows before locking prompt style.
                    if self._looks_like_unix_target():
                        self.is_windows = False
                        self.platform_detected = True
                        return
                    if not self._looks_like_windows_target():
                        self.is_windows = False
                        self.platform_detected = True
                        return
                    self.is_windows = True
                    self.platform_detected = True
                    # Extract path only: result may be "C:\path>cd" or "C:\path>" or banner+path; take first C:\... line
                    path_for_cd = self._extract_windows_path_from_cd_result(result_clean)
                    if path_for_cd:
                        self._set_current_directory(path_for_cd)
                    else:
                        self._set_current_directory("C:\\Users\\user")
                    
                    # Update environment for Windows
                    self.environment_vars = {
                        'PATH': 'C:\\Windows\\System32;C:\\Windows',
                        'USERPROFILE': self.current_directory.replace('/', '\\'),
                        'USERNAME': 'user',
                        'PWD': self.current_directory.replace('/', '\\'),
                        'COMSPEC': 'C:\\Windows\\System32\\cmd.exe'
                    }
                    self.hostname = "localhost"
                    return
            
            # Method 2: Try PowerShell-specific command
            result = self._send_command_raw('$PSVersionTable.PSVersion', timeout=2)
            if result and ('Major' in result or 'Version' in result or result.strip().isdigit()):
                self.is_windows = True
                self.platform_detected = True
                # Get current directory
                pwd_result = self._send_command_raw('pwd', timeout=2)
                if pwd_result:
                    # PowerShell pwd might return full path
                    path = pwd_result.strip()
                    if path.startswith('Path'):
                        # Parse "Path : C:\Users\..."
                        parts = path.split(':', 1)
                        if len(parts) > 1:
                            path = parts[1].strip()
                    self._set_current_directory(path)
                else:
                    self._set_current_directory("C:\\Users\\user")
                
                self.environment_vars = {
                    'PATH': 'C:\\Windows\\System32;C:\\Windows',
                    'USERPROFILE': self.current_directory.replace('/', '\\'),
                    'USERNAME': 'user',
                    'PWD': self.current_directory.replace('/', '\\'),
                    'COMSPEC': 'C:\\Windows\\System32\\cmd.exe'
                }
                self.hostname = "localhost"
                return
            
            # Method 3: Try echo %OS% (CMD)
            result = self._send_command_raw('echo %OS%', timeout=2)
            if result:
                result_lower = result.lower().strip()
                if 'windows' in result_lower or 'nt' in result_lower:
                    self.is_windows = True
                    self.platform_detected = True
                    # Get current directory
                    cd_result = self._send_command_raw('cd', timeout=2)
                    path_for_cd = self._extract_windows_path_from_cd_result(cd_result.strip()) if cd_result else None
                    if path_for_cd:
                        self._set_current_directory(path_for_cd)
                    else:
                        self._set_current_directory("C:\\Users\\user")
                    
                    self.environment_vars = {
                        'PATH': 'C:\\Windows\\System32;C:\\Windows',
                        'USERPROFILE': self.current_directory.replace('/', '\\'),
                        'USERNAME': 'user',
                        'PWD': self.current_directory.replace('/', '\\'),
                        'COMSPEC': 'C:\\Windows\\System32\\cmd.exe'
                    }
                    self.hostname = "localhost"
                    return
            
            # If none of the Windows detection methods worked, assume Unix-like
            self.is_windows = False
            self.platform_detected = True
        except Exception as e:
            # If detection fails, default to Unix
            self.is_windows = False
            self.platform_detected = True
    
    def _use_command_marker(self) -> bool:
        """Framed Unix commands use a trailing marker; raw stagers use echo + idle recv."""
        if self.is_windows:
            return False
        if self._session_stager_line_mode():
            return False
        if self._session_pty_mode():
            return False
        return True

    def _wrap_unix_command(self, command: str) -> str:
        cmd = (command or "").strip()
        if not cmd:
            return cmd
        if not self.is_windows:
            cmd = apply_root_elevate(self.framework, self.session_id, cmd)
        return f"({cmd}) 2>&1; printf '\\n{self._CMD_MARKER}\\n'"

    def _looks_like_stager_command_echo(self, line: str, command: str) -> bool:
        if not line or not command:
            return False
        line_stripped = line.strip()
        cmd = command.strip()
        if line_stripped == cmd:
            return True
        if line_stripped.startswith(cmd + " "):
            return True
        return False

    def _recv_until_idle(self, timeout: float, *, idle_seconds: float = 0.35) -> bytes:
        response = b""
        start_time = time.time()
        max_wait = max(0.2, float(timeout))
        last_data_at = 0.0

        while self.connection and time.time() - start_time < max_wait:
            remaining = max_wait - (time.time() - start_time)
            if remaining <= 0:
                break
            try:
                self.connection.settimeout(min(0.3, remaining))
                data = self.connection.recv(4096)
                if not data:
                    break
                response += data
                last_data_at = time.time()
            except (TimeoutError, socket.timeout):
                if response and last_data_at and (time.time() - last_data_at) >= idle_seconds:
                    break
                continue

        return response

    def _recv_until_framed(self, *, use_marker: bool, timeout: float) -> bytes:
        response = b""
        marker_bytes = self._CMD_MARKER.encode("utf-8")
        start_time = time.time()
        max_wait = max(0.2, float(timeout))

        while self.connection and time.time() - start_time < max_wait:
            remaining = max_wait - (time.time() - start_time)
            if remaining <= 0:
                break
            try:
                self.connection.settimeout(min(0.35, remaining))
                data = self.connection.recv(4096)
                if not data:
                    self._refresh_connection()
                    if not self._connection_alive():
                        self.connection = None
                    break
                response += data
                if use_marker and marker_bytes in response:
                    break
            except (TimeoutError, socket.timeout):
                if use_marker:
                    if marker_bytes in response:
                        break
                    continue
                if response:
                    break
                continue
            except AttributeError:
                break

        return response

    def _no_response_error(self) -> Dict[str, Any]:
        if self._connection_alive():
            return {
                "output": "",
                "status": 1,
                "error": "No response from remote shell (timeout)",
            }
        return self._disconnect_error()

    def _send_command_raw(self, command: str, timeout: float = 5.0) -> Optional[str]:
        with self._transport_lock:
            self._refresh_connection()
            self._normalize_connection()
            if not self.connection:
                return None

            try:
                # Windows shells expect CRLF; Unix /bin/sh treats bare CR as part of the command name.
                newline = (
                    '\r\n'
                    if self.is_windows or self._session_websocket_line_mode()
                    else '\n'
                )
                outbound = command
                stager_mode = self._session_stager_line_mode()
                use_marker = self._use_command_marker() and bool((command or "").strip())
                if use_marker:
                    outbound = self._wrap_unix_command(command)
                effective_timeout = float(timeout)
                if stager_mode:
                    floor = 60.0 if self._session_websocket_line_mode() else 8.0
                    effective_timeout = max(effective_timeout, floor)
                cmd_bytes = (outbound + newline).encode('utf-8', errors='ignore')
                self.connection.sendall(cmd_bytes)

                if stager_mode:
                    response = self._recv_until_idle(effective_timeout)
                else:
                    response = self._recv_until_framed(use_marker=use_marker, timeout=effective_timeout)

                self._reset_socket_timeout()

                if not stager_mode and use_marker and self._CMD_MARKER.encode("utf-8") not in response:
                    return None

                if not response:
                    return None

                # Decode response
                decoded = response.decode('utf-8', errors='ignore')
                if use_marker and self._CMD_MARKER in decoded:
                    decoded = decoded.rsplit(self._CMD_MARKER, 1)[0]
                # Remove command echo / PowerShell prompts if present
                lines = decoded.split('\n')
                filtered_lines = []
                current_path_windows = None
                if self.is_windows:
                    current_path_windows = self._normalize_windows_path_for_prompt(self.current_directory).rstrip("\\").lower()

                for line in lines:
                    line_stripped = line.strip()
                    # Skip empty lines
                    if not line_stripped:
                        continue
                    # Skip remote prompt-only lines to avoid double prompt in interactive shell.
                    if self._looks_like_remote_prompt_line(line_stripped):
                        continue
                    if self._looks_like_wrapped_command_echo(line_stripped, command):
                        continue
                    if self._session_stager_line_mode() and self._looks_like_stager_command_echo(line_stripped, command):
                        continue
                    if self._CMD_MARKER in line_stripped:
                        continue
                    line_lower = line_stripped.lower()
                    # Skip Windows CMD banner lines (so they never appear in command output)
                    if any(banner in line_lower for banner in [
                        'microsoft windows [version',
                        '(c) microsoft corporation',
                        'tous droits', 'all rights reserved', 'tous droits rservs'
                    ]):
                        continue
                    # Skip CMD-style prompt lines: "C:\path>" or "C:\path>command" (keep for 'cd' so we can extract path)
                    if command.strip() != 'cd' and re.match(r'^[A-Za-z]:\\.*\s*>', line_stripped):
                        continue
                    # Skip command echo
                    if line_stripped == command.strip():
                        continue
                    # Skip PowerShell prompt patterns (PS C:\path> / PS C:\path>> / repeated PS)
                    if self.is_windows and re.match(r'^\s*(?:PS\s+)+([A-Z]:\\.*)\s*>{1,2}\s*$', line_stripped, re.IGNORECASE):
                        continue
                    # Also skip prompt-like patterns missing drive (rare): "PS \Users\...>"
                    if self.is_windows and re.match(r'^\s*(?:PS\s+)+\\.*\s*>{1,2}\s*$', line_stripped, re.IGNORECASE):
                        continue
                    # Skip lines that are just the current path (PowerShell sometimes echoes it)
                    if self.is_windows and current_path_windows:
                        path_candidate = self._normalize_windows_path(line_stripped).rstrip("\\").lower()
                        if path_candidate == current_path_windows:
                            continue
                    filtered_lines.append(line)

                result = '\n'.join(filtered_lines).strip()
                return result if result else None
            except (ConnectionResetError, BrokenPipeError) as e:
                print_error(f"Connection closed by target: {e}")
                self.connection = None
                return None
            except OSError as e:
                if getattr(e, 'winerror', None) == 10054 or getattr(e, 'errno', None) == 10054:
                    print_error("Connection closed by target (WinError 10054). The payload process may have exited.")
                    self.connection = None
                    return None
                print_error(f"Error sending command: {e}")
                return None
            except Exception as e:
                print_error(f"Error sending command: {e}")
                return None
    
    def _filter_output(self, output: str) -> str:
        if not output:
            return output
        
        lines = output.split('\n')
        filtered_lines = []
        import re
        
        # Get current directory path for comparison (normalize both formats)
        current_path_windows = self.current_directory.replace('/', '\\') if self.is_windows else None
        current_path_unix = self.current_directory
        
        for i, line in enumerate(lines):
            line_stripped = line.strip()
            if not line_stripped:
                continue
            
            line_lower = line_stripped.lower()
            
            if self._CMD_MARKER in line_stripped:
                continue
            if self._looks_like_remote_prompt_line(line_stripped):
                continue
            
            # Skip lines containing directory labels in various languages
            if any(keyword in line_lower for keyword in [
                'répertoire', 'repertoire', 'directory', 'rép', 'rép.',
            ]):
                # This is a directory label line, skip it completely
                continue
            
            # Skip Windows dir header lines
            if self.is_windows:
                # Skip header line with "Mode", "LastWriteTime", "Length", "Name"
                if all(header in line_lower for header in ['mode', 'lastwritetime', 'length', 'name']):
                    continue
                # Skip separator line (dashes)
                if re.match(r'^[\s\-]+$', line_stripped):
                    continue
                # Skip lines that are just "Répertoire de ..." or similar
                if re.match(r'^\s*(r[ée]pertoire|directory)\s+(de|of|:)\s*', line_lower):
                    continue
                
                # Skip lines that are just the current path (PowerShell sometimes echoes it)
                # Check if line is exactly the current path (with or without trailing backslash)
                path_normalized = line_stripped.replace('/', '\\').rstrip('\\')
                if current_path_windows and path_normalized.lower() == current_path_windows.lower().rstrip('\\'):
                    # This is just the path being echoed, skip it
                    continue
                
                # Also check for PowerShell prompt-like patterns (PS C:\path>)
                if re.match(r'^\s*PS\s+[A-Z]:\\.*>?\s*$', line_stripped, re.IGNORECASE):
                    continue
            else:
                # For Unix, skip only the "total" line
                if line_lower.startswith('total '):
                    continue
                
                # Skip lines that are just the current path
                if current_path_unix and line_stripped == current_path_unix:
                    continue
            
            # Keep all other lines
            filtered_lines.append(line)
        
        # Additional check: if the last line is just the path, remove it
        if filtered_lines and self.is_windows:
            last_line = filtered_lines[-1].strip()
            if current_path_windows and last_line.replace('/', '\\').lower() == current_path_windows.lower().rstrip('\\'):
                filtered_lines.pop()
        
        return '\n'.join(filtered_lines)
    
    def execute_command(self, command: str) -> Dict[str, Any]:
        if not command.strip():
            return {'output': '', 'status': 0, 'error': ''}
        
        # Add to history
        self.add_to_history(command)

        self._refresh_connection()
        self._normalize_connection()
        
        # If we have a connection, use it to execute commands remotely
        if self.connection:
            if not getattr(self, "_identity_synced", False):
                self._sync_remote_identity()
            elif not self.platform_detected:
                self._detect_platform()

            # Windows: toggle / wrap PowerShell mode (cmd underneath, PS one-shot per line)
            original_command = command
            if self.is_windows:
                low = command.strip().lower()
                if low in ("cmd", "exit-ps", "exit-powershell") and self._powershell_mode_enabled():
                    self.set_powershell_mode(False)
                    return {
                        "output": "PowerShell mode disabled — back to cmd.exe\n",
                        "status": 0,
                        "error": "",
                    }
                if low == "powershell" and not self._powershell_mode_enabled():
                    probe = self._send_command_raw(
                        'powershell -NoP -NonI -Command "Write-Output PS_OK"',
                        timeout=8.0,
                    )
                    if not probe or "PS_OK" not in probe:
                        return {
                            "output": "",
                            "status": 1,
                            "error": "PowerShell is not available on the target",
                        }
                    self.set_powershell_mode(True)
                    return {
                        "output": (
                            "PowerShell mode enabled on this session.\n"
                            "Commands are wrapped with powershell -EncodedCommand.\n"
                            "Type 'cmd' to return to cmd.exe mode.\n"
                        ),
                        "status": 0,
                        "error": "",
                    }
                if (
                    self._powershell_mode_enabled()
                    and low not in ("help", "history", "clear", "exit", "back", "background")
                ):
                    command = self._wrap_as_powershell(command)
            
            # Parse command (use original for builtins like cd when wrapped)
            parse_src = original_command if (
                self.is_windows and command.lstrip().lower().startswith("powershell ")
            ) else command
            try:
                parts = shlex.split(parse_src) if not self.is_windows else parse_src.split()
                cmd = parts[0] if parts else parse_src
                args = parts[1:] if len(parts) > 1 else []
            except ValueError:
                # Fallback for Windows-style commands
                parts = parse_src.split()
                cmd = parts[0] if parts else parse_src
                args = parts[1:] if len(parts) > 1 else []

            # When wrapped, skip local cd/pwd special-cases — send wrapped PS then refresh cwd
            wrapped_ps = self.is_windows and command.lstrip().lower().startswith("powershell ")
            
            # Handle built-in commands that need special processing
            if not wrapped_ps and cmd.lower() in ['cd', 'pwd', 'whoami']:
                # These might need special handling, but try remote first
                result = self._send_command_raw(command, timeout=5.0)
                if result is not None:
                    if cmd.lower() == 'cd':
                        # If cd succeeded, update local current_directory deterministically (no remote pwd needed)
                        # Filter result to remove path echo
                        filtered_result = self._filter_output(result)
                        # Don't show output for successful cd (standard behavior)
                        if 'error' not in filtered_result.lower() and 'not found' not in filtered_result.lower() and 'cannot' not in filtered_result.lower():
                            # Update directory locally based on argument (if any)
                            if self.is_windows:
                                target = args[0] if args else self.current_directory
                                # Special cases: cd with no args keeps directory (or goes home)
                                if not args:
                                    remote = self._fetch_remote_cwd(timeout=10.0)
                                    if remote:
                                        self._set_current_directory(remote)
                                else:
                                    new_dir = self._normalize_windows_path(target)
                                    self._set_current_directory(new_dir)
                            else:
                                # Unix-like: compute locally if possible
                                if args:
                                    target = args[0]
                                    if not target.startswith('/'):
                                        target = os.path.join(self.current_directory, target)
                                    self.current_directory = os.path.normpath(target)
                            return {'output': '', 'status': 0, 'error': ''}
                        else:
                            return {'output': '', 'status': 1, 'error': filtered_result if filtered_result else 'cd: No such file or directory'}
                    elif cmd.lower() == 'pwd':
                        if self.is_windows:
                            remote_path = self._fetch_remote_cwd()
                            if remote_path:
                                self._set_current_directory(remote_path)
                            return {'output': self._normalize_windows_path_for_prompt(self.current_directory) + '\n', 'status': 0, 'error': ''}
                        if result:
                            cleaned = self._clean_path(result)
                            if cleaned:
                                self.current_directory = cleaned
                                return {'output': cleaned + '\n', 'status': 0, 'error': ''}
                            self.current_directory = result.strip()
                            return {'output': result.strip() + '\n', 'status': 0, 'error': ''}
                    
                    return {'output': result + '\n' if result else '', 'status': 0, 'error': ''}
                else:
                    if self._is_remote_session():
                        return self._no_response_error()
                    if cmd in self.builtin_commands:
                        return self.builtin_commands[cmd](args)
            
            # For other commands, send directly to remote
            result = self._send_command_raw(command, timeout=10.0)
            if result is not None:
                # Filter output to remove unwanted lines
                filtered_result = self._filter_output(result)
                # Update current directory if command was cd (fallback for commands not caught above)
                if cmd.lower() == 'cd':
                    import time
                    time.sleep(0.3)
                    new_dir = self._fetch_remote_cwd()
                    if new_dir:
                        self._set_current_directory(new_dir)
                return {'output': filtered_result + '\n' if filtered_result else '', 'status': 0, 'error': ''}
            else:
                return self._no_response_error() if self._is_remote_session() else {
                    'output': '',
                    'status': 1,
                    'error': 'Connection lost or no response',
                }
        
        if self._is_remote_session():
            return self._disconnect_error()

        # Fallback: execute locally if no connection (for testing/development)
        # Parse command
        try:
            parts = shlex.split(command)
            cmd = parts[0]
            args = parts[1:] if len(parts) > 1 else []
        except ValueError as e:
            return {'output': '', 'status': 1, 'error': f'Parse error: {str(e)}'}
        
        # Check for built-in commands
        if cmd in self.builtin_commands:
            try:
                return self.builtin_commands[cmd](args)
            except Exception as e:
                return {'output': '', 'status': 1, 'error': f'Built-in command error: {str(e)}'}
        
        # Try to execute as external command (local fallback)
        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                cwd=self.current_directory,
                env={**os.environ, **self.environment_vars},
                timeout=30
            )
            return {
                'output': result.stdout,
                'status': result.returncode,
                'error': result.stderr
            }
        except subprocess.TimeoutExpired:
            return {'output': '', 'status': 1, 'error': 'Command timed out'}
        except Exception as e:
            return {'output': '', 'status': 1, 'error': f'Execution error: {str(e)}'}
    
    def get_available_commands(self) -> List[str]:
        return list(self.builtin_commands.keys())
    
    # Built-in command implementations
    def _cmd_cd(self, args: List[str]) -> Dict[str, Any]:
        # If we have a connection, use remote execution
        if self.connection:
            if not args:
                target_dir = self.environment_vars.get('HOME', '/home/user') if not self.is_windows else 'C:\\Users\\user'
            else:
                target_dir = args[0]
            
            cmd = f'cd {target_dir}'
            result = self._send_command_raw(cmd, timeout=2.0)
            
            # Try to get new directory (this is what we'll display in the prompt)
            new_path = self._fetch_remote_cwd()
            if new_path:
                self._set_current_directory(new_path)
            
            # Filter result to remove unwanted text
            if result:
                filtered_result = self._filter_output(result)
                # If cd succeeded, don't show output (standard behavior)
                if 'error' not in filtered_result.lower() and 'not found' not in filtered_result.lower() and 'cannot' not in filtered_result.lower():
                    return {'output': '', 'status': 0, 'error': ''}
                else:
                    return {'output': '', 'status': 1, 'error': filtered_result if filtered_result else f'cd: {target_dir}: No such file or directory'}
            else:
                # If no error message, assume success
                return {'output': '', 'status': 0, 'error': ''}
        
        # Fallback to local
        if not args:
            target_dir = self.environment_vars.get('HOME', '/home/user') if not self.is_windows else 'C:\\Users\\user'
        else:
            target_dir = args[0]
        
        # Handle relative paths
        if self.is_windows:
            if ':' not in target_dir and not target_dir.startswith('\\'):
                target_dir = os.path.join(self.current_directory, target_dir)
        else:
            if not target_dir.startswith('/'):
                target_dir = os.path.join(self.current_directory, target_dir)
        
        # Normalize path
        target_dir = os.path.normpath(target_dir)
        
        if os.path.exists(target_dir) and os.path.isdir(target_dir):
            self.current_directory = target_dir
            self.environment_vars['PWD'] = target_dir
            return {'output': '', 'status': 0, 'error': ''}
        else:
            return {'output': '', 'status': 1, 'error': f'cd: {target_dir}: No such file or directory'}
    
    def _cmd_pwd(self, args: List[str]) -> Dict[str, Any]:
        # If we have a connection, get actual directory from remote
        if self.connection:
            remote_path = self._fetch_remote_cwd()
            if remote_path:
                self._set_current_directory(remote_path)
                if self.is_windows:
                    prompt_path = self._normalize_windows_path_for_prompt(self.current_directory)
                else:
                    prompt_path = self.current_directory
                return {'output': prompt_path + '\n', 'status': 0, 'error': ''}
        
        return {'output': self.current_directory + '\n', 'status': 0, 'error': ''}
    
    def _cmd_ls(self, args: List[str]) -> Dict[str, Any]:
        if self.is_windows:
            # Redirect to dir command on Windows
            return self._cmd_dir(args)
        
        try:
            if args and any(str(a).startswith("-") for a in args):
                result = subprocess.run(
                    ["ls", *args],
                    cwd=self.current_directory,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                output = result.stdout or result.stderr
                return {
                    'output': output + ('\n' if output and not output.endswith('\n') else ''),
                    'status': result.returncode,
                    'error': '' if result.returncode == 0 else (result.stderr or '').strip(),
                }

            if not args:
                target_dir = self.current_directory
            else:
                target_dir = args[0]
                if not target_dir.startswith('/'):
                    target_dir = os.path.join(self.current_directory, target_dir)
            
            if not os.path.exists(target_dir):
                return {'output': '', 'status': 1, 'error': f'ls: {target_dir}: No such file or directory'}
            
            if not os.path.isdir(target_dir):
                return {'output': target_dir + '\n', 'status': 0, 'error': ''}
            
            # List directory contents
            items = os.listdir(target_dir)
            items.sort()
            
            # Format output
            output_lines = []
            for item in items:
                item_path = os.path.join(target_dir, item)
                if os.path.isdir(item_path):
                    output_lines.append(f"{item}/")
                elif os.path.isfile(item_path):
                    output_lines.append(item)
                else:
                    output_lines.append(f"{item}*")
            
            return {'output': '\n'.join(output_lines) + '\n', 'status': 0, 'error': ''}
        except Exception as e:
            return {'output': '', 'status': 1, 'error': f'ls error: {str(e)}'}
    
    def _cmd_dir(self, args: List[str]) -> Dict[str, Any]:
        # If we have a connection, use remote execution
        if self.connection:
            cmd = 'dir' + (' ' + ' '.join(args) if args else '')
            result = self._send_command_raw(cmd, timeout=5.0)
            if result is not None:
                # Filter output to remove "Répertoire" and headers
                filtered_result = self._filter_output(result)
                return {'output': filtered_result + '\n' if filtered_result else '', 'status': 0, 'error': ''}
        
        # Fallback to local (for testing)
        try:
            if not args:
                target_dir = self.current_directory
            else:
                target_dir = args[0]
            
            if not os.path.exists(target_dir):
                return {'output': '', 'status': 1, 'error': f'dir: {target_dir}: No such file or directory'}
            
            if not os.path.isdir(target_dir):
                return {'output': target_dir + '\n', 'status': 0, 'error': ''}
            
            # List directory contents
            items = os.listdir(target_dir)
            items.sort()
            
            # Format output (Windows style)
            output_lines = []
            for item in items:
                item_path = os.path.join(target_dir, item)
                if os.path.isdir(item_path):
                    output_lines.append(f"<DIR>  {item}")
                else:
                    output_lines.append(f"       {item}")
            
            return {'output': '\n'.join(output_lines) + '\n', 'status': 0, 'error': ''}
        except Exception as e:
            return {'output': '', 'status': 1, 'error': f'dir error: {str(e)}'}
    
    def _cmd_whoami(self, args: List[str]) -> Dict[str, Any]:
        return {'output': self.username + '\n', 'status': 0, 'error': ''}
    
    def _cmd_id(self, args: List[str]) -> Dict[str, Any]:
        uid = 0 if self.is_root else 1000
        gid = 0 if self.is_root else 1000
        groups = "0" if self.is_root else "1000"
        return {'output': f'uid={uid}({self.username}) gid={gid}({self.username}) groups={groups}({self.username})\n', 'status': 0, 'error': ''}
    
    def _cmd_echo(self, args: List[str]) -> Dict[str, Any]:
        output = ' '.join(args) if args else ''
        return {'output': output + '\n', 'status': 0, 'error': ''}
    
    def _cmd_env(self, args: List[str]) -> Dict[str, Any]:
        env_output = []
        for key, value in self.environment_vars.items():
            env_output.append(f"{key}={value}")
        return {'output': '\n'.join(env_output) + '\n', 'status': 0, 'error': ''}
    
    def _cmd_export(self, args: List[str]) -> Dict[str, Any]:
        if not args:
            return {'output': '', 'status': 0, 'error': ''}
        
        for arg in args:
            if '=' in arg:
                key, value = arg.split('=', 1)
                self.environment_vars[key] = value
            else:
                # Export existing variable
                if arg in os.environ:
                    self.environment_vars[arg] = os.environ[arg]
        
        return {'output': '', 'status': 0, 'error': ''}
    
    def _cmd_unset(self, args: List[str]) -> Dict[str, Any]:
        for arg in args:
            self.environment_vars.pop(arg, None)
        return {'output': '', 'status': 0, 'error': ''}
    
    def _cmd_history(self, args: List[str]) -> Dict[str, Any]:
        limit = 50
        if args and args[0].isdigit():
            limit = int(args[0])
        
        history = self.get_history(limit)
        output_lines = []
        for i, cmd in enumerate(history, 1):
            output_lines.append(f"{i:4d}  {cmd}")
        
        return {'output': '\n'.join(output_lines) + '\n', 'status': 0, 'error': ''}
    
    def _cmd_clear(self, args: List[str]) -> Dict[str, Any]:
        return {'output': '\033[2J\033[H', 'status': 0, 'error': ''}
    
    def _cmd_help(self, args: List[str]) -> Dict[str, Any]:
        help_text = """Available commands:
  cd [dir]        Change directory
  pwd             Print working directory
  ls [dir]        List directory contents
  whoami          Print current user
  id              Print user and group IDs
  echo [text]     Echo text
  env             Print environment variables
  export [var=val] Set environment variable
  unset [var]     Unset environment variable
  history [n]     Show command history
  clear           Clear screen
  help            Show this help
  exit            Exit shell"""
        return {'output': help_text + '\n', 'status': 0, 'error': ''}
    
    def _cmd_exit(self, args: List[str]) -> Dict[str, Any]:
        self.deactivate()
        return {'output': 'exit\n', 'status': 0, 'error': ''}

    def _session_pty_mode(self) -> bool:
        """Return True when the session was created with a PTY-capable payload."""
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return False
        session = self.framework.session_manager.get_session(self.session_id)
        if not session or not getattr(session, "data", None):
            return False
        return bool(session.data.get("pty_mode"))

    def _session_stager_line_mode(self) -> bool:
        """True for raw dup2+/bin/sh stagers that require line-based framing."""
        if self._session_websocket_line_mode():
            return True
        if not self.framework or not hasattr(self.framework, "session_manager"):
            return False
        session = self.framework.session_manager.get_session(self.session_id)
        if not session or not getattr(session, "data", None):
            return False
        return bool(session.data.get("stager_line_mode"))

    def supports_pty_mode(self) -> bool:
        """True only for payloads that explicitly negotiated PTY mode."""
        if not self.connection:
            return False
        from lib.shell.pty_runtime import terminal_raw_supported

        if not terminal_raw_supported():
            return False
        # Live banner wins over a wrong stager_line_mode stamp from reverse_tcp.
        if self._detect_live_pty_banner():
            return True
        if self._session_pty_mode():
            return True
        if self._session_stager_line_mode():
            return False
        return False

    def _peek_socket_prefix(self, max_len: int = 72) -> bytes:
        """Non-destructively inspect pending socket bytes (stager-safe)."""
        if not self.connection:
            return b""
        sock = self.connection
        inner = getattr(sock, "_inner", sock)
        inner = getattr(inner, "_sock", inner)
        if not hasattr(inner, "recv"):
            return b""
        old_timeout = None
        if hasattr(inner, "gettimeout"):
            try:
                old_timeout = inner.gettimeout()
            except Exception:
                old_timeout = None
        try:
            if hasattr(inner, "settimeout"):
                inner.settimeout(0.0)
            if hasattr(socket, "MSG_PEEK"):
                return inner.recv(max_len, socket.MSG_PEEK) or b""
            return b""
        except (BlockingIOError, TimeoutError, socket.timeout):
            return b""
        except Exception:
            return b""
        finally:
            if hasattr(inner, "settimeout") and old_timeout is not None:
                try:
                    inner.settimeout(old_timeout)
                except Exception:
                    pass

    def start_interactive_shell_loop(self) -> bool:
        """
        Persistent PTY/ConPTY relay — full terminal (tab completion, sudo, pagers).

        Ctrl+] returns to KittySploit without killing the remote session.
        Returns False when PTY is unavailable or the remote stays silent so the
        caller can fall back to line mode.
        """
        if not self.connection:
            print_error("No socket connection available for PTY mode.")
            return False

        from lib.shell.pty_runtime import PTY_MAGIC, relay_socket_terminal

        from lib.implant.identity import HELLO_MAGIC
        from core.output_handler import print_info, print_error

        old_timeout = None
        if hasattr(self.connection, "gettimeout"):
            try:
                old_timeout = self.connection.gettimeout()
            except Exception:
                old_timeout = None

        # Non-destructive peek: stager sockets must not be drained before /bin/sh is ready.
        try:
            peek = self._peek_socket_prefix(len(PTY_MAGIC) + 64)
            if not peek.startswith(PTY_MAGIC) and not self._session_pty_mode():
                print_info("Stager shell detected — use line mode (PTY skipped).")
                return False
            if peek.startswith(PTY_MAGIC):
                consumed = self.connection.recv(len(PTY_MAGIC))
                peek = peek[len(consumed) :]
                self._mark_session_flag("pty_mode", True)
                self._mark_session_flag("stager_line_mode", False)
            hello_prefix = f"{HELLO_MAGIC}:".encode()
            if peek.startswith(hello_prefix) and b"\n" in peek:
                line, _, rest = peek.partition(b"\n")
                self.connection.recv(len(line) + 1)
                peek = rest
            if peek:
                import sys

                sys.stdout.buffer.write(peek)
                sys.stdout.flush()
        except Exception:
            pass
        finally:
            if hasattr(self.connection, "settimeout"):
                try:
                    self.connection.settimeout(old_timeout)
                except Exception:
                    pass

        label = "ConPTY" if self.is_windows else "PTY"
        print_info(f"Interactive {label} mode — tab completion, sudo, full TTY.")
        print_info("Ctrl+C interrupts the remote job; Ctrl+] or back/background/exit + Enter returns to KittySploit (session stays open).")

        ok = relay_socket_terminal(self.connection, alive_timeout=3.0)
        if not ok:
            print_error(
                "PTY produced no output (dead or broken implant). "
                "Falling back to line mode."
            )
            return False
        print_info("Returned from PTY mode.")
        return True
