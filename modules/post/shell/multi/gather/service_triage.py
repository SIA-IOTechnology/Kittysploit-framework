"""Show the current state and recent events of a named service."""

import json
import re
from datetime import datetime, timezone

from kittysploit import OptInteger, OptString, Platform, Post, SessionType, print_error, print_info, print_table, print_warning
from lib.post.shell.host_inventory import HostInventoryMixin


_UNIT_NAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.:@-]{0,239}")
_WINDOWS_TRIAGE = r"""
$ErrorActionPreference = 'Stop'
$name = '__SERVICE_NAME__'
$service = Get-CimInstance Win32_Service | Where-Object Name -eq $name | Select-Object -First 1
$out = @{found = [bool]$service; state = @{}; events = @(); journal_available = $true; scan_capped = $false}
if ($service) {
    $out.state = @{name = $service.Name; display_name = $service.DisplayName; state = $service.State
                   pid = $service.ProcessId; start_mode = $service.StartMode; exit_code = $service.ExitCode}
    try {
        $entries = @(Get-WinEvent -FilterHashtable @{LogName = 'System'; ProviderName = 'Service Control Manager'
            StartTime = (Get-Date).AddMinutes(-__MINUTES__); Id = 7000,7001,7009,7011,7022,7023,7024,7031,7034,7035,7036,7040
        } -MaxEvents 500)
        $out.scan_capped = $entries.Count -eq 500
        $out.events = @($entries | Where-Object {
            $values = $_.Properties.Value
            $values -contains $service.Name -or $values -contains $service.DisplayName
        } | Select-Object -First __LIMIT__ | ForEach-Object {
            $message = [string]$_.Message
            @{time = $_.TimeCreated.ToUniversalTime().ToString('o'); id = $_.Id; level = $_.LevelDisplayName
              message = $message.Substring(0, [Math]::Min(400, $message.Length))}
        })
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $out.journal_available = $false }
    }
}
$out | ConvertTo-Json -Depth 6 -Compress
"""


def _readable_message(value):
    return " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value or "")).split())[:400]


def _journal_events(raw):
    events = []
    for line in raw.splitlines():
        entry = json.loads(line)
        if not isinstance(entry, dict):
            raise ValueError("Invalid system journal entry.")
        stamp = entry.get("__REALTIME_TIMESTAMP")
        try:
            time = datetime.fromtimestamp(int(stamp) / 1_000_000, timezone.utc).isoformat()
        except (ValueError, TypeError, OSError, OverflowError):
            time = "unknown"
        message = entry.get("MESSAGE")
        events.append({"time": time, "level": entry.get("PRIORITY"),
                       "message": _readable_message(message) if isinstance(message, str) else "(binary or unavailable)"})
    return events


class Module(Post, HostInventoryMixin):
    __info__ = {
        "name": "Session Service Triage",
        "description": "Review a named service's state and recent service events on Linux or Windows",
        "author": "KittySploit Team",
        "platform": Platform.MULTI,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER, SessionType.WINRM],
        "tags": ["gather", "diagnostics", "services", "logs"],
    }

    service = OptString("", "Exact Windows service name or Linux systemd service unit", True)
    minutes = OptInteger(60, "Event lookback window in minutes (1-1440)", False)
    max_events = OptInteger(15, "Maximum events to return (1-50)", False)

    def _linux_triage(self, name, minutes, limit):
        if not _UNIT_NAME.fullmatch(name):
            raise ValueError("Invalid systemd service name.")
        unit = name if name.endswith(".service") else f"{name}.service"
        raw = self.linux_inventory_command(
            "systemctl show --no-pager -p Id -p LoadState -p ActiveState -p SubState -p Result "
            f"-p MainPID -p ExecMainStatus -p NRestarts -- {unit}"
        )
        if raw is None:
            raise ValueError("Could not read the service through systemd.")
        state = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
        if state.get("LoadState") == "not-found" or not state.get("Id"):
            return {"found": False}
        journal = self.linux_inventory_command(
            f"journalctl --no-pager -o json --output-fields=MESSAGE,PRIORITY --reverse "
            f"--since=-{minutes}min --lines={limit} --unit={unit}"
        )
        return {"found": True, "state": state, "journal_available": journal is not None,
                "events": _journal_events(journal) if journal else []}

    def run(self):
        try:
            name, minutes, limit = str(self.service or "").strip(), int(self.minutes), int(self.max_events)
            if not name or len(name) > 240 or not name.isprintable():
                raise ValueError("Specify a valid service name.")
            if not 1 <= minutes <= 1440 or not 1 <= limit <= 50:
                raise ValueError("Use 1–1440 minutes and a limit of 1–50 events.")
            if self.inventory_platform() == "linux":
                report = self._linux_triage(name, minutes, limit)
            else:
                # Insert the caller-supplied literal only after replacing macro values.
                script = _WINDOWS_TRIAGE.replace("__MINUTES__", str(minutes)).replace("__LIMIT__", str(limit))
                report = self.windows_inventory_json(script.replace("__SERVICE_NAME__", self.win_ps_single_quote(name)))
        except (ValueError, KeyError, TypeError) as exc:
            print_error(str(exc))
            return self.module_result(success=False, error=str(exc))

        if not report.get("found"):
            print_error(f"Service not found: {name}")
            return self.module_result(success=False, error="Service not found")
        print_table(["Field", "Value"], list(report["state"].items()))
        if not report.get("journal_available"):
            print_warning("The service event log was unavailable to this session.")
        elif not report["events"]:
            print_info(f"No matching service events visible in the last {minutes} minutes.")
        if report.get("scan_capped"):
            print_warning("Windows event search was limited to the latest 500 service-control events.")
        for event in report["events"]:
            event["message"] = _readable_message(event.get("message"))
        if report["events"]:
            print_table(["Time (UTC)", "Event / level", "Message"], [
                (event["time"], event.get("id") or event.get("level") or "", event["message"])
                for event in report["events"]
            ])
        return self.module_result(data=report)
