#!/usr/bin/env python3
"""Copy canonical KittyCosmic Pro UI from extensions/ to apps/KittyCosmic (dev mirror)."""

from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANON = ROOT / "extensions" / "kittycosmic" / "kittycosmic" / "latest" / "src" / "kittyos_cosmic"
MIRROR = ROOT / "apps" / "KittyCosmic" / "src" / "kittyos_cosmic"
ENTRY_CANON = ROOT / "extensions" / "kittycosmic" / "kittycosmic" / "latest" / "src" / "kittycosmic.py"
ENTRY_MIRROR = ROOT / "apps" / "KittyCosmic" / "src" / "kittycosmic.py"
TOML_CANON = ROOT / "extensions" / "kittycosmic" / "kittycosmic" / "latest" / "extension.toml"
TOML_MIRROR = ROOT / "apps" / "KittyCosmic" / "extension.toml"


def copy_tree(src: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)


def main() -> None:
    if not CANON.is_dir():
        raise SystemExit(f"Canonical tree missing: {CANON}")
    copy_tree(CANON, MIRROR)
    for src, dest in ((ENTRY_CANON, ENTRY_MIRROR), (TOML_CANON, TOML_MIRROR)):
        if src.is_file():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
    print(f"Synced {CANON} -> {MIRROR}")


if __name__ == "__main__":
    main()