#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import csv
import io
import json

from kittysploit import *

from lib.post.windows.session import WindowsSessionMixin

_MARKER_BEGIN = "__KS_PDH_JSON__"
_MARKER_END = "__KS_PDH_END__"
_MARKER_ERR = "__KS_PDH_ERR__"


class Module(Post, WindowsSessionMixin):
    __info__ = {
        "name": "Windows Gather Process Enum via PDH",
        "description": (
            "Enumerate running processes through pdh.dll performance counters "
            "(\\\\Process(*)\\\\ID Process), avoiding CreateToolhelp32Snapshot, "
            "EnumProcesses, and NtQuerySystemInformation. Optional EDR name filter "
            "and tasklist fallback for comparison or when PDH fails."
        ),
        "author": "KittySploit Team",
        "platform": Platform.WINDOWS,
        "session_type": [SessionType.METERPRETER, SessionType.SHELL],
        "references": [
            "https://attack.mitre.org/techniques/T1057/",
            "https://learn.microsoft.com/en-us/windows/win32/perfctrs/using-the-pdh-functions-to-consume-counter-data",
        ],
        "agent": {
            "risk": "passive",
            "effects": ["reconnaissance"],
            "expected_requests": 2,
            "reversible": True,
            "approval_required": False,
            "produces": ["risk_signals"],
            "cost": 0.5,
            "noise": 0.25,
            "value": 0.85,
            "requires": {"capabilities_any": ["shell"], "capabilities_all": []},
            "chain": {
                "consumes_capabilities": ["shell"],
                "produces_capabilities": [],
            },
        },
    }

    output_format = OptEnum(
        ["table", "json"],
        "Output format for process list",
        False,
        "table",
    )
    filter_edr = OptBool(
        False,
        "Only show processes matching common EDR/AV image names",
        False,
    )
    fallback_tasklist = OptBool(
        True,
        "If PDH enumeration fails, fall back to tasklist /FO CSV",
        False,
    )
    include_system_idle = OptBool(
        False,
        "Include Idle/_Total and PID 0 instances from PDH",
        False,
    )

    _EDR_PROCESSES = (
        "MsMpEng",
        "MsSense",
        "SenseIR",
        "SenseCncProxy",
        "CSFalconService",
        "CSFalconContainer",
        "SentinelAgent",
        "SentinelHelperService",
        "elastic-agent",
        "elastic-endpoint",
        "cb",
        "RepMgr",
        "RepUtils",
        "CylanceSvc",
        "TaniumClient",
        "sysmon",
        "Sysmon64",
    )

    @staticmethod
    def _opt_str(opt, default: str = "") -> str:
        if opt is None:
            return default
        if hasattr(opt, "value"):
            return str(opt.value).strip()
        return str(opt).strip()

    @staticmethod
    def _opt_bool(opt, default: bool = False) -> bool:
        if opt is None:
            return default
        if hasattr(opt, "value"):
            return bool(opt.value)
        return bool(opt)

    @staticmethod
    def _base_image_name(pdh_name: str) -> str:
        name = (pdh_name or "").strip()
        if "#" in name:
            name = name.split("#", 1)[0]
        if name.lower().endswith(".exe"):
            name = name[:-4]
        return name

    def _pdh_script(self) -> str:
        skip_idle = "$true" if not self._opt_bool(self.include_system_idle) else "$false"
        return rf"""
$ErrorActionPreference = 'Stop'
$SkipIdle = {skip_idle}
try {{
    if (-not ("PdhProcessEnum" -as [type])) {{
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class PdhProcessEnum {{
    public const uint PDH_FMT_LONG = 0x00000200;
    public const uint PDH_MORE_DATA = 0x800007D2;

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhOpenQuery(string szDataSource, IntPtr dwUserData, out IntPtr phQuery);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhAddEnglishCounter(
        IntPtr hQuery, string szFullCounterPath, IntPtr dwUserData, out IntPtr phCounter);

    [DllImport("pdh.dll")]
    private static extern uint PdhCollectQueryData(IntPtr hQuery);

    [DllImport("pdh.dll")]
    private static extern uint PdhCloseQuery(IntPtr hQuery);

    [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint PdhGetFormattedCounterArray(
        IntPtr hCounter,
        uint dwFormat,
        ref uint lpdwBufferSize,
        ref uint lpdwItemCount,
        IntPtr lpBuffer);

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct PDH_FMT_COUNTERVALUE {{
        [FieldOffset(0)] public uint CStatus;
        [FieldOffset(8)] public int longValue;
    }}

    [StructLayout(LayoutKind.Sequential)]
  private struct PDH_FMT_COUNTERVALUE_ITEM_W {{
        public IntPtr szName;
        public PDH_FMT_COUNTERVALUE FmtValue;
    }}

    public static object[] Collect(bool skipIdle) {{
        IntPtr hQuery = IntPtr.Zero;
        IntPtr hCounter = IntPtr.Zero;
        var rows = new List<object>();
        try {{
            uint st = PdhOpenQuery(null, IntPtr.Zero, out hQuery);
            if (st != 0) {{
                throw new InvalidOperationException("PdhOpenQuery status=0x" + st.ToString("X8"));
            }}
            st = PdhAddEnglishCounter(hQuery, @"\Process(*)\ID Process", IntPtr.Zero, out hCounter);
            if (st != 0) {{
                throw new InvalidOperationException("PdhAddEnglishCounter status=0x" + st.ToString("X8"));
            }}
            st = PdhCollectQueryData(hQuery);
            if (st != 0) {{
                throw new InvalidOperationException("PdhCollectQueryData status=0x" + st.ToString("X8"));
            }}

            uint bufSize = 0;
            uint itemCount = 0;
            st = PdhGetFormattedCounterArray(hCounter, PDH_FMT_LONG, ref bufSize, ref itemCount, IntPtr.Zero);
            if (st != PDH_MORE_DATA && st != 0) {{
                throw new InvalidOperationException(
                    "PdhGetFormattedCounterArray(size) status=0x" + st.ToString("X8"));
            }}
            if (bufSize == 0 || itemCount == 0) {{
                return rows.ToArray();
            }}

            IntPtr buf = Marshal.AllocHGlobal((int)bufSize);
            try {{
                st = PdhGetFormattedCounterArray(hCounter, PDH_FMT_LONG, ref bufSize, ref itemCount, buf);
                if (st != 0) {{
                    throw new InvalidOperationException(
                        "PdhGetFormattedCounterArray status=0x" + st.ToString("X8"));
                }}

                int itemSize = Marshal.SizeOf(typeof(PDH_FMT_COUNTERVALUE_ITEM_W));
                IntPtr cursor = buf;
                for (uint i = 0; i < itemCount; i++) {{
                    var entry = (PDH_FMT_COUNTERVALUE_ITEM_W)Marshal.PtrToStructure(
                        cursor, typeof(PDH_FMT_COUNTERVALUE_ITEM_W));
                    string name = Marshal.PtrToStringUni(entry.szName) ?? string.Empty;
                    int pid = entry.FmtValue.longValue;
                    cursor = IntPtr.Add(cursor, itemSize);

                    if (skipIdle) {{
                        if (pid <= 0) {{ continue; }}
                        if (name.Equals("_Total", StringComparison.OrdinalIgnoreCase)) {{ continue; }}
                        if (name.Equals("Idle", StringComparison.OrdinalIgnoreCase)) {{ continue; }}
                    }}
                    rows.Add(new {{ name = name, pid = pid }});
                }}
            }} finally {{
                Marshal.FreeHGlobal(buf);
            }}
        }} finally {{
            if (hQuery != IntPtr.Zero) {{
                PdhCloseQuery(hQuery);
            }}
        }}
        return rows.ToArray();
    }}
}}
'@ -ErrorAction Stop
    }}

    $items = [PdhProcessEnum]::Collect($SkipIdle)
    if (-not $items -or $items.Count -eq 0) {{
        throw [System.InvalidOperationException]::new('PDH returned zero process instances')
    }}
    $payload = $items | ConvertTo-Json -Compress -Depth 4
    Write-Output '{_MARKER_BEGIN}'
    Write-Output $payload
    Write-Output '{_MARKER_END}'
}} catch {{
    Write-Output ('{_MARKER_ERR}' + $_.Exception.Message)
}}
"""

    def _parse_pdh_output(self, raw: str):
        if not raw:
            return None, "empty output"
        for line in raw.splitlines():
            if line.startswith(_MARKER_ERR):
                return None, line[len(_MARKER_ERR) :].strip() or "PDH error"
        if _MARKER_BEGIN not in raw or _MARKER_END not in raw:
            return None, "PDH markers missing (Add-Type blocked or script failed)"
        try:
            body = raw.split(_MARKER_BEGIN, 1)[1].split(_MARKER_END, 1)[0].strip()
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            return None, f"JSON parse error: {exc}"
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return None, "unexpected JSON shape"
        processes = []
        for row in data:
            if not isinstance(row, dict):
                continue
            name = str(row.get("name", "")).strip()
            try:
                pid = int(row.get("pid", 0))
            except (TypeError, ValueError):
                continue
            processes.append({"name": name, "pid": pid, "source": "pdh"})
        if not processes:
            return None, "no processes after parse"
        return processes, None

    def _parse_tasklist_csv(self, raw: str):
        processes = []
        if not raw:
            return processes
        reader = csv.reader(io.StringIO(raw))
        for row in reader:
            if len(row) < 2:
                continue
            image = row[0].strip().strip('"')
            pid_s = row[1].strip().strip('"')
            if not image or image.lower() == "image name":
                continue
            try:
                pid = int(pid_s)
            except ValueError:
                continue
            base = image[:-4] if image.lower().endswith(".exe") else image
            processes.append({"name": base, "pid": pid, "source": "tasklist"})
        return processes

    def _matches_edr(self, name: str) -> bool:
        base = self._base_image_name(name).lower()
        for needle in self._EDR_PROCESSES:
            if base == needle.lower():
                return True
        return False

    def _apply_filters(self, processes: list) -> list:
        if not self._opt_bool(self.filter_edr):
            return processes
        return [p for p in processes if self._matches_edr(p.get("name", ""))]

    def _print_table(self, processes: list, *, source: str) -> None:
        print_info(f"Source: {source} | Entries: {len(processes)}")
        if not processes:
            print_status("No processes matched the current filter.")
            return
        sorted_rows = sorted(
            processes,
            key=lambda p: (self._base_image_name(p["name"]).lower(), p["pid"]),
        )
        name_w = max(len("Name"), max(len(p["name"]) for p in sorted_rows))
        pid_w = max(len("PID"), max(len(str(p["pid"])) for p in sorted_rows))
        print_info(f"{'PID'.rjust(pid_w)}  {'Name'.ljust(name_w)}")
        print_info(f"{'-' * pid_w}  {'-' * name_w}")
        for row in sorted_rows:
            print_info(f"{str(row['pid']).rjust(pid_w)}  {row['name'].ljust(name_w)}")

    def _print_json(self, processes: list, *, source: str) -> None:
        doc = {
            "source": source,
            "count": len(processes),
            "processes": processes,
        }
        print_info(json.dumps(doc, indent=2, ensure_ascii=False))

    def _emit(self, processes: list, *, source: str) -> None:
        fmt = self._opt_str(self.output_format, "table").lower()
        if fmt == "json":
            self._print_json(processes, source=source)
        else:
            self._print_table(processes, source=source)

    def run(self):
        if not self.win_require_windows():
            return False
        if not self.win_require_powershell():
            return False

        print_info("=" * 60)
        print_info("Process enumeration via PDH (pdh.dll)")
        print_status(
            "API path: PdhOpenQuery → \\\\Process(*)\\\\ID Process → PdhGetFormattedCounterArray"
        )

        raw = self.win_run_powershell(self._pdh_script(), timeout=45)
        processes, err = self._parse_pdh_output(raw or "")
        source = "pdh"

        if err:
            print_warning(f"PDH enumeration failed: {err}")
            if not self._opt_bool(self.fallback_tasklist):
                print_error("fallback_tasklist disabled — aborting.")
                return False
            print_info("-" * 60)
            print_status("Falling back to tasklist (CreateToolhelp32Snapshot path)")
            csv_out = self.win_execute("tasklist /FO CSV /NH", timeout=40, wrap_job=False)
            processes = self._parse_tasklist_csv(csv_out or "")
            source = "tasklist"
            if not processes:
                print_error("tasklist fallback returned no rows.")
                return False

        processes = self._apply_filters(processes)
        print_info("-" * 60)
        self._emit(processes, source=source)

        if self._opt_bool(self.filter_edr) and source == "pdh":
            hits = [self._base_image_name(p["name"]) for p in processes]
            if hits:
                print_warning(f"EDR/AV matches ({len(hits)}): {', '.join(sorted(set(hits), key=str.lower))}")
            else:
                print_status("No known EDR/AV names in PDH output.")

        print_info("=" * 60)
        return True