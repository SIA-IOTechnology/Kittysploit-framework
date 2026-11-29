#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Cross-platform atomic JSON writes (Windows-safe when readers hold the target open)."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping


def _sharing_violation(exc: OSError) -> bool:
    winerr = getattr(exc, "winerror", None)
    if winerr in {5, 32, 183}:
        return True
    return exc.errno in {13, 16, 26}


def _write_inplace(path: Path, tmp_path: Path) -> None:
    """Last resort on Windows when os.replace cannot delete/replace the target."""
    text = tmp_path.read_text(encoding="utf-8")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    tmp_path.unlink(missing_ok=True)


def _acquire_lock(lock_path: Path, *, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + max(0.5, timeout)
    while time.monotonic() < deadline:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            return
        except FileExistsError:
            time.sleep(0.06)
        except OSError:
            time.sleep(0.06)
    try:
        lock_path.unlink(missing_ok=True)
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
    except OSError as exc:
        raise TimeoutError(f"could not acquire lock {lock_path}") from exc


def _release_lock(lock_path: Path) -> None:
    try:
        lock_path.unlink(missing_ok=True)
    except OSError:
        pass


def atomic_write_json_file(path: Path, payload: Mapping[str, Any], *, lock_timeout: float = 10.0) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(path.suffix + ".lock")
    _acquire_lock(lock_path, timeout=lock_timeout)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_json_", suffix=path.suffix or ".json", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False, default=str)
            handle.flush()
            os.fsync(handle.fileno())
        last_exc: OSError | None = None
        for attempt in range(20):
            try:
                if path.exists():
                    os.replace(tmp_path, path)
                else:
                    os.replace(tmp_path, path)
                last_exc = None
                break
            except OSError as exc:
                last_exc = exc
                if attempt < 19 and _sharing_violation(exc):
                    time.sleep(0.05 * (attempt + 1))
                    continue
                if _sharing_violation(exc):
                    try:
                        _write_inplace(path, tmp_path)
                        last_exc = None
                        break
                    except OSError as write_exc:
                        raise write_exc from exc
                raise
        if last_exc is not None:
            raise last_exc
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        _release_lock(lock_path)