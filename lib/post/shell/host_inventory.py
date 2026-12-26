"""Read-only inventory of listeners, process identities, and service state."""

import json
import re
from collections import defaultdict
from datetime import datetime, timezone

from lib.post.linux.session import LinuxSessionMixin
from lib.post.windows.session import WindowsSessionMixin


SNAPSHOT_FORMAT = "kittysploit.host-inventory.v1"
_COMPLETE = "__KS_INVENTORY_COMPLETE__"
_ABSENT = "__KS_UNAVAILABLE__"
_WINDOWS_INVENTORY = r"""
$ErrorActionPreference = 'Stop'
$out = @{hostname = $env:COMPUTERNAME; listeners = @(); processes = $null; services = $null; issues = @()}
try {
    $out.processes = @(Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath, CreationDate |
        ForEach-Object {
            $started = if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') }
            @{pid = $_.ProcessId; name = $_.Name; executable = $_.ExecutablePath; started = $started}
        })
} catch { $out.issues += 'Process inventory unavailable' }
try {
    $out.services = @(Get-CimInstance Win32_Service -Property Name, State, StartMode, ProcessId |
        ForEach-Object { @{name = $_.Name; state = $_.State; start_mode = $_.StartMode; pid = $_.ProcessId} })
} catch { $out.issues += 'Service inventory unavailable' }
foreach ($protocol in @('tcp', 'udp')) {
    try {
        $entries = if ($protocol -eq 'tcp') { Get-NetTCPConnection | Where-Object State -eq Listen }
                   else { Get-NetUDPEndpoint }
        $out.listeners += @($entries | Where-Object { $_.LocalPort -gt 0 } | ForEach-Object {
            $owner = if ($_.OwningProcess -gt 0) { $_.OwningProcess }
            @{protocol = $protocol; address = $_.LocalAddress; port = $_.LocalPort; pids = @($owner)}
        })
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*') {
            $out.issues += "$protocol listener inventory unavailable"
        }
    }
}
$out | ConvertTo-Json -Depth 6 -Compress
"""


def _processes(raw, with_units):
    rows = []
    for line in raw.splitlines():
        parts = line.split(maxsplit=7 if with_units else 6)
        if len(parts) != (8 if with_units else 7) or not parts[0].isdigit():
            return None
        pid, started = int(parts[0]), " ".join(parts[1:6])
        service = parts[6] if with_units else ""
        rows.append({
            "pid": pid, "started": started, "name": parts[-1], "executable": None,
            "services": [service] if service.endswith(".service") else [],
        })
    return rows


def _listeners(raw):
    rows = []
    for line in raw.splitlines():
        parts = line.split(maxsplit=6)
        if len(parts) < 6 or parts[0] not in {"tcp", "udp"}:
            return None
        address, _, port = parts[4].rpartition(":")
        if not port.isdecimal():
            return None
        owners = re.findall(r"\bpid=(\d+)\b", parts[6]) if len(parts) == 7 else []
        rows.append({"protocol": parts[0], "address": address.strip("[]"),
                     "port": int(port), "pids": sorted({int(pid) for pid in owners})})
    return rows


def _systemd_services(raw):
    rows = []
    for line in raw.splitlines():
        parts = line.split(maxsplit=4)
        if len(parts) < 4 or not parts[0].endswith(".service"):
            return None
        name, loaded, state, substate = parts[:4]
        rows.append({"name": name, "load_state": loaded, "state": state, "substate": substate})
    return rows


class HostInventoryMixin(LinuxSessionMixin, WindowsSessionMixin):
    def inventory_platform(self):
        if self._linux_session_type() == "winrm":
            return "windows"
        # A marker rules out command echoes and transport error text.
        if self.linux_inventory_command("uname -s") == "Linux":
            return "linux"
        if self.win_is_windows():
            return "windows"
        raise ValueError("A Linux or Windows session is required.")

    def linux_inventory_command(self, command):
        output = self.linux_execute(
            f"(export LC_ALL=C; {command}) 2>/dev/null && printf '\\n{_COMPLETE}\\n' "
            f"|| printf '\\n{_ABSENT}\\n'",
            timeout=30,
        )
        body, _, marker = output.strip().rpartition("\n")
        if output.strip() == _COMPLETE:
            return ""
        return body.strip() if marker.strip() == _COMPLETE else None

    def windows_inventory_json(self, script):
        encoded = self.win_encode_powershell(script)
        output = self.win_execute(
            f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}", timeout=40, wrap_job=False,
        )
        for line in reversed(output.splitlines()):
            if line.strip().startswith("{"):
                result = json.loads(line)
                if isinstance(result, dict):
                    return result
        raise ValueError("No PowerShell report was returned from the session.")

    def _linux_inventory(self):
        host = self.linux_inventory_command("uname -n")
        if not host or "\n" in host:
            raise ValueError("Could not identify the Linux host.")
        raw_processes = self.linux_inventory_command("ps -e -o pid=,lstart=,unit=,comm=")
        with_units = raw_processes is not None
        if not with_units:
            raw_processes = self.linux_inventory_command("ps -e -o pid=,lstart=,comm=")
        raw_listeners = self.linux_inventory_command("ss -H -l -n -t -u -p")
        raw_services = self.linux_inventory_command(
            "systemctl list-units --type=service --all --no-legend --no-pager --plain"
        )
        sections = {
            "processes": _processes(raw_processes, with_units) if raw_processes is not None else None,
            "services": _systemd_services(raw_services) if raw_services is not None else None,
            "listeners": _listeners(raw_listeners) if raw_listeners is not None else None,
        }
        issues = [f"{name} inventory unavailable" for name, value in sections.items() if value is None]
        if not with_units:
            issues.append("Process-to-systemd unit association unavailable")
        return {"hostname": host, **sections, "issues": issues}

    def collect_host_inventory(self):
        platform = self.inventory_platform()
        if platform == "linux":
            report = self._linux_inventory()
        else:
            report = self.windows_inventory_json(_WINDOWS_INVENTORY)
            services_by_pid = defaultdict(list)
            for service in report.get("services") or []:
                if service.get("pid"):
                    services_by_pid[service["pid"]].append(service["name"])
            for process in report.get("processes") or []:
                process["services"] = sorted(services_by_pid[process["pid"]])
        return {
            "format": SNAPSHOT_FORMAT, "platform": platform,
            "captured_at": datetime.now(timezone.utc).isoformat(), **report,
        }


    def linux_listener_executables(self, rows):
        pids = sorted({row["pid"] for row in rows if row["pid"]})
        if not pids:
            return {}
        numbers = " ".join(str(int(pid)) for pid in pids)
        raw = self.linux_inventory_command(
            f'for pid in {numbers}; do path=$(readlink "/proc/$pid/exe") '
            '&& printf "%s\\t%s\\n" "$pid" "$path"; done; :'
        ) or ""
        paths = {}
        for line in raw.splitlines():
            pid, delimiter, path = line.partition("\t")
            if delimiter and pid.isdecimal() and path:
                paths[int(pid)] = path
        return paths


def listener_rows(report, port=0, pid=0, protocol="any"):
    processes = {row["pid"]: row for row in report.get("processes") or []}
    for listener in report.get("listeners") or []:
        if (port and listener["port"] != port) or (protocol != "any" and listener["protocol"] != protocol):
            continue
        for owner in filter(None, listener["pids"] or []):
            if not pid or pid == owner:
                process = processes.get(owner, {})
                yield {**listener, "pid": owner, "process": process.get("name"),
                       "executable": process.get("executable"), "services": process.get("services") or []}
        if not pid and not any(listener["pids"]):
            yield {**listener, "pid": None, "process": None, "executable": None, "services": []}
