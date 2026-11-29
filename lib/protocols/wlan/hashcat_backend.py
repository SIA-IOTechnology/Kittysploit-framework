"""Optional hashcat integration for WPA mode 22000 (.hc22000)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

_WIN_CREATION = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def hashcat_available() -> bool:
    return bool(shutil.which("hashcat"))


def _run(cmd: List[str], timeout: float = 900.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=_WIN_CREATION,
    )


def crack_hc22000(
    hash_path: str | Path,
    wordlist: str | Path,
    *,
    timeout: float = 900.0,
    extra_args: List[str] | None = None,
) -> Tuple[Dict[str, str], str]:
    """Run hashcat -m 22000. On success returns ({\"password\": \"...\"}, \"ok\")."""
    hp = Path(hash_path)
    wl = Path(wordlist)
    if not hp.is_file():
        return {}, "hash file missing"
    if not wl.is_file():
        return {}, "wordlist missing"
    if not hashcat_available():
        return {}, "hashcat not in PATH"

    with tempfile.TemporaryDirectory(prefix="kitty-hc-") as tmp:
        out_file = Path(tmp) / "cracked.txt"
        cmd = [
            "hashcat",
            "-m",
            "22000",
            "-a",
            "0",
            "--quiet",
            "--potfile-disable",
            "-o",
            str(out_file),
            str(hp),
            str(wl),
        ]
        if extra_args:
            cmd.extend(extra_args)
        proc = _run(cmd, timeout=timeout)
        if proc.returncode not in (0, 1):
            err = (proc.stderr or proc.stdout or "hashcat failed").strip()
            return {}, err
        if not out_file.is_file():
            return {}, "no match"

        for line in out_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                pwd = line.rsplit(":", 1)[-1].strip()
                if pwd:
                    return {"password": pwd}, "ok"
        return {}, "no match"