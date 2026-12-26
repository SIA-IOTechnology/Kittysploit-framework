"""Identify the local processes and services behind listening ports."""

from kittysploit import OptChoice, OptInteger, Platform, Post, SessionType, print_error, print_info, print_table, print_warning
from lib.post.shell.host_inventory import HostInventoryMixin, listener_rows


class Module(Post, HostInventoryMixin):
    __info__ = {
        "name": "Session Listener Owners",
        "description": "Correlate local TCP listeners and UDP endpoints with their owning processes and services",
        "author": "KittySploit Team",
        "platform": Platform.MULTI,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER, SessionType.WINRM],
        "tags": ["gather", "diagnostics", "services", "listeners"],
    }

    port = OptInteger(0, "Local port to show (0 = all)", False)
    pid = OptInteger(0, "Owner PID to show (0 = all)", False)
    protocol = OptChoice("any", "Protocol filter", False, choices=["any", "tcp", "udp"])

    def run(self):
        try:
            port, pid = int(self.port), int(self.pid)
            if not 0 <= port <= 65535 or pid < 0:
                raise ValueError("Expected a port from 0 to 65535 and a non-negative PID.")
            report = self.collect_host_inventory()
            rows = list(listener_rows(report, port, pid, str(self.protocol)))
            if report["platform"] == "linux":
                paths = self.linux_listener_executables(rows)
                for row in rows:
                    row["executable"] = paths.get(row["pid"])
        except (ValueError, KeyError, TypeError) as exc:
            print_error(str(exc))
            return self.module_result(success=False, error=str(exc))

        for issue in report["issues"]:
            print_warning(issue)
        if report["listeners"] is None or sum("listener inventory unavailable" in issue for issue in report["issues"]) == 2:
            return self.module_result(success=False, error="Listener inventory unavailable")
        if rows:
            print_table(["Protocol", "Address", "Port", "PID", "Process", "Executable", "Service"], [
                (row["protocol"], row["address"], row["port"], row["pid"] or "unknown",
                 row["process"] or "unknown", row["executable"] or "unknown",
                 ", ".join(row["services"]) or "unknown")
                for row in rows
            ])
        else:
            print_info("No visible listeners match those filters.")
        return self.module_result(data={"hostname": report["hostname"], "listeners": rows, "issues": report["issues"]})
