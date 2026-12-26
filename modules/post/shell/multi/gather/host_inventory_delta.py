"""Capture local host state and compare it with a previous snapshot."""

import json
from pathlib import Path
from uuid import uuid4

from kittysploit import OptString, Platform, Post, SessionType, print_error, print_info, print_success, print_table, print_warning
from lib.post.shell.host_inventory import HostInventoryMixin
from lib.post.shell.inventory_delta import compare_inventory


def _summary(row):
    if "protocol" in row:
        owners = ", ".join(f"PID {pid} {name}".rstrip() for pid, name, _ in row["owners"])
        return f"{row['protocol']}/{row['port']} {row['address']} ({owners or 'owner unknown'})"
    if "started" in row:
        services = ", ".join(row.get("services") or [])
        return f"PID {row['pid']} {row['name']}" + (f" ({services})" if services else "")
    details = [row.get(key) for key in ("state", "substate", "load_state", "start_mode") if row.get(key)]
    return f"{row['name']} [{'/'.join(details) or 'unknown'}]"


class Module(Post, HostInventoryMixin):
    __info__ = {
        "name": "Session Host Inventory Delta",
        "description": "Save a host inventory or compare local processes, services and listeners with an earlier capture",
        "author": "KittySploit Team",
        "platform": Platform.MULTI,
        "session_type": [SessionType.SHELL, SessionType.SSH, SessionType.METERPRETER, SessionType.WINRM],
        "tags": ["gather", "diagnostics", "inventory", "diff"],
    }

    baseline = OptString("", "Path to a previous local snapshot (empty captures a baseline)", False)
    output = OptString("", "Path to save the current local snapshot", False)

    def run(self):
        baseline = str(self.baseline or "").strip()
        output = str(self.output or "").strip()
        try:
            before = json.loads(Path(baseline).expanduser().read_text(encoding="utf-8-sig")) if baseline else None
            report = self.collect_host_inventory()
            if not isinstance(report.get("hostname"), str) or not report["hostname"]:
                raise ValueError("Could not identify the host.")
            if all(report[section] is None for section in ("services", "processes", "listeners")):
                raise ValueError("No inventory sections were available.")
            comparison = compare_inventory(before, report) if baseline else None
            if output or not baseline:
                destination = Path(output).expanduser() if output else Path(f"host-inventory-{uuid4().hex[:12]}.json")
                with destination.open("x", encoding="utf-8") as handle:
                    json.dump(report, handle, indent=2)
                    handle.write("\n")
                print_success(f"Saved snapshot to {destination.resolve()}")
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            print_error(str(exc))
            return self.module_result(success=False, error=str(exc))

        for issue in report["issues"]:
            print_warning(issue)
        if comparison is not None:
            for section in comparison["skipped"]:
                print_warning(f"{section}: skipped because at least one capture was incomplete")
            for section, changes in comparison["changes"].items():
                counts = ", ".join(f"{len(items)} {kind}" for kind, items in changes.items())
                print_info(f"{section}: {counts}")
                rows = [(kind, _summary(row)) for kind in ("added", "removed") for row in changes[kind]]
                rows.extend(("changed", f"{_summary(row['before'])} → {_summary(row['after'])}")
                            for row in changes["changed"])
                if rows:
                    print_table(["Change", "Item"], rows[:30])
                    if len(rows) > 30:
                        print_info(f"Showing 30 of {len(rows)} changes in this section.")
        return self.module_result(data={"snapshot": report, "comparison": comparison})
