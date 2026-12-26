#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""PE / binary analysis: headers, imports, and ROP gadgets."""

from __future__ import annotations

import os
from typing import List, Optional

from interfaces.command_system.base_command import BaseCommand
from core.output_handler import print_error, print_info, print_status, print_success, print_warning
from core.lib.binary_format import detect_binary_format
from core.lib.pe_analyzer import PEAnalyzer
from core.lib.elf_analyzer import ELFAnalyzer
from core.lib.rop_lib import ROPExploit


def _parse_flag(args: List[str], flag: str, default: Optional[int] = None) -> tuple[List[str], Optional[int]]:
    out: List[str] = []
    value = default
    i = 0
    while i < len(args):
        if args[i] == flag and i + 1 < len(args):
            try:
                value = int(args[i + 1])
            except ValueError:
                print_warning(f"Invalid {flag} value: {args[i + 1]}")
            i += 2
            continue
        out.append(args[i])
        i += 1
    return out, value


def _parse_grep(args: List[str]) -> tuple[List[str], Optional[str]]:
    out: List[str] = []
    needle: Optional[str] = None
    i = 0
    while i < len(args):
        if args[i] in ("--grep", "-g") and i + 1 < len(args):
            needle = args[i + 1]
            i += 2
            continue
        out.append(args[i])
        i += 1
    return out, needle


class PeAnalyzeCommand(BaseCommand):
    """Inspect PE binaries (and ELF fallback) for structure, imports, and gadgets."""

    @property
    def name(self) -> str:
        return "pe_analyze"

    @property
    def aliases(self) -> List[str]:
        return ["pe"]

    @property
    def description(self) -> str:
        return "Analyze PE binaries: headers, import table, and ROP gadgets (ELF summary supported)"

    @property
    def usage(self) -> str:
        return (
            "pe_analyze <path> [summary|imports|gadgets|rop] "
            "[--max N] [--grep text] [--filter dll]"
        )

    @property
    def help_text(self) -> str:
        return f"""
{self.description}

Usage: {self.usage}

Subcommands (default: summary):
  summary   PE/ELF headers and section overview
  imports   DLL / dynamic symbol imports
  gadgets   List ROP gadgets (Capstone ret-scan on PE)
  rop       Initialize ROPExploit and cache gadgets for chaining helpers

Options:
  --max N       Maximum gadgets to list (default: 40)
  --grep, -g    Filter gadget instructions (substring)
  --filter X    Filter imports (DLL name substring, imports mode only)

Examples:
  pe_analyze C:/Users/you/Downloads/app.exe
  pe_analyze "C:\\Windows\\System32\\cmd.exe"
  pe_analyze payload.dll imports --filter kernel
  pe_analyze vuln.exe gadgets --max 25 --grep pop
  pe_analyze service.exe rop --max 100
"""

    def execute(self, args: List[str], **kwargs) -> bool:
        if not args or args[0] in ("--help", "-h", "help"):
            print_info(self.help_text)
            return True

        path = os.path.normpath(os.path.expanduser(args[0].strip('"')))
        if not os.path.isfile(path):
            if (
                len(path) > 2
                and path[1] == ":"
                and path[2] not in (os.sep, "/")
            ):
                print_error(f"File not found: {path}")
                print_warning(
                    "Windows path was mangled (\\U, \\D, …). Use forward slashes "
                    '(C:/Users/...) or quote the path: pe_analyze "C:\\Users\\..."'
                )
            else:
                print_error(f"File not found: {path}")
            return False

        rest = list(args[1:])
        filter_text: Optional[str] = None
        if "--filter" in rest:
            idx = rest.index("--filter")
            if idx + 1 < len(rest):
                filter_text = rest[idx + 1].lower()
            rest = rest[:idx] + rest[idx + 2 :]
        rest, max_gadgets = _parse_flag(rest, "--max", 40)
        rest, grep = _parse_grep(rest)

        sub = (rest[0].lower() if rest else "summary").strip()
        fmt = detect_binary_format(path)
        if not fmt:
            print_error("Not a PE (MZ) or ELF binary")
            return False

        if sub == "summary":
            return self._run_summary(path, fmt)
        if sub == "imports":
            return self._run_imports(path, fmt, filter_text)
        if sub in ("gadgets", "rop"):
            return self._run_gadgets(path, fmt, sub == "rop", max_gadgets or 40, grep)
        print_error(f"Unknown subcommand: {sub}")
        print_info(self.usage)
        return False

    def _run_summary(self, path: str, fmt: str) -> bool:
        print_status(f"Analyzing {fmt.upper()} image: {path}")
        if fmt == "pe":
            analysis = PEAnalyzer.analyze(path)
            if not analysis:
                return False
            imp = PEAnalyzer.find_imports(path)
            print_info(
                f"Imports: {sum(len(v) for v in imp.values())} symbols in {len(imp)} DLL(s)"
            )
            return True
        analyzer = ELFAnalyzer(path)
        info = analyzer.get_binary_info()
        print_success(f"ELF {info.get('architecture')} entry=0x{info.get('entry_point', 0):x}")
        print_info(f"Sections: {info.get('section_count')}  Symbols: {info.get('symbol_count')}")
        return True

    def _run_imports(self, path: str, fmt: str, filter_text: Optional[str]) -> bool:
        if fmt == "pe":
            imports = PEAnalyzer.find_imports(path)
        else:
            try:
                exploit = ROPExploit(path)
                imports = exploit.get_imports()
            except Exception as exc:
                print_error(str(exc))
                return False

        if filter_text:
            imports = {
                dll: names
                for dll, names in imports.items()
                if filter_text in dll.lower()
            }

        if not imports:
            print_warning("No imports matched")
            return True

        for dll in sorted(imports.keys()):
            names = imports[dll]
            print_success(f"{dll} ({len(names)})")
            for fn in names[:30]:
                print(f"    {fn}")
            if len(names) > 30:
                print_info(f"    ... and {len(names) - 30} more")
        return True

    def _run_gadgets(
        self,
        path: str,
        fmt: str,
        rop_mode: bool,
        max_gadgets: int,
        grep: Optional[str],
    ) -> bool:
        try:
            exploit = ROPExploit(path)
        except Exception as exc:
            print_error(str(exc))
            return False

        if rop_mode:
            print_info(
                f"ROPExploit ready ({exploit.binary_format}, {exploit.arch}{exploit.bits})"
            )

        gadgets = exploit.find_gadgets(max_gadgets=max_gadgets)
        shown = gadgets
        if grep:
            g = grep.lower()
            shown = [x for x in gadgets if g in x.instruction.lower()]

        print_success(f"Showing {min(len(shown), max_gadgets)} gadget(s)")
        for gadget in shown[:max_gadgets]:
            print(f"  0x{gadget.address:x}  [{gadget.gadget_type}]  {gadget.instruction}")

        if grep and not shown:
            print_warning(f"No gadgets matched --grep {grep!r}")
        return True