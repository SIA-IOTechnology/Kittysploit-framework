"""Compare two local host inventory documents."""

from collections import defaultdict

from lib.post.shell.host_inventory import SNAPSHOT_FORMAT, listener_rows


def _diff(before, after):
    return {
        "added": [after[key] for key in sorted(after.keys() - before.keys())],
        "removed": [before[key] for key in sorted(before.keys() - after.keys())],
        "changed": [
            {"before": before[key], "after": after[key]}
            for key in sorted(before.keys() & after.keys()) if before[key] != after[key]
        ],
    }


def _processes(report):
    return {
        (row["pid"], row.get("started") or "", row["name"]): row for row in report["processes"]
    }


def _services(report):
    return {row["name"]: {key: value for key, value in row.items() if key != "pid"} for row in report["services"]}


def _listener_groups(report):
    processes = {process["pid"]: process for process in report.get("processes") or []}
    endpoints = defaultdict(set)
    for row in listener_rows(report):
        key = (row["protocol"], row["address"], row["port"])
        if row["pid"] is None:
            endpoints.setdefault(key, set())
        else:
            process = processes.get(row["pid"], {})
            endpoints[key].add((row["pid"], row["process"] or "", process.get("started") or ""))
    return {
        key: {"protocol": key[0], "address": key[1], "port": key[2], "owners": sorted(owners)}
        for key, owners in endpoints.items()
    }


def _section_available(report, section):
    if not isinstance(report.get(section), list):
        return False
    labels = {
        "processes": {"Process inventory unavailable"},
        "services": {"Service inventory unavailable"},
        "listeners": {"tcp listener inventory unavailable", "udp listener inventory unavailable"},
    }
    return not labels[section].intersection(report.get("issues") or [])


def compare_inventory(before, after):
    for report in (before, after):
        if (
            not isinstance(report, dict) or report.get("format") != SNAPSHOT_FORMAT
            or not isinstance(report.get("hostname"), str) or not report["hostname"]
            or report.get("platform") not in {"linux", "windows"}
        ):
            raise ValueError("Invalid host inventory snapshot.")
    if (before["platform"], before["hostname"].casefold()) != (after["platform"], after["hostname"].casefold()):
        raise ValueError("The snapshot platform or host name differs from the active session.")

    changes = {}
    skipped = []
    for section, index in (("processes", _processes), ("services", _services), ("listeners", _listener_groups)):
        if not _section_available(before, section) or not _section_available(after, section):
            skipped.append(section)
            continue
        left, right = index(before), index(after)
        if section == "listeners":
            # An invisible PID is distinct from a confirmed change of owner.
            for key in left.keys() & right.keys():
                if not left[key]["owners"] or not right[key]["owners"]:
                    left[key]["owners"] = right[key]["owners"] = []
        changes[section] = _diff(left, right)
    return {"changes": changes, "skipped": skipped}
