"""Single-member file / ZIP / minimal-RAR writers for file-format modules."""

from __future__ import annotations

import struct
import zipfile
import zlib
from pathlib import Path


class SingleMemberArchiveMixin:
    """Pack one named member into a plaintext file, ZIP, or minimal RAR5 archive."""

    @staticmethod
    def sanitize_archive_member_name(name: str) -> str:
        base = (name or "document").strip()
        for bad in ("/", "\\", ":", "\x00"):
            base = base.replace(bad, "_")
        base = base.strip(". ")
        return (base[:200] or "document")

    @classmethod
    def _minimal_rar5_single_file(cls, entry_name: str, content: bytes) -> bytes:
        name_bytes = entry_name.encode("utf-8")
        header = struct.pack("<BI", 3, len(name_bytes) + 32)
        file_block = b"\x03" + struct.pack("<H", 0)
        file_block += struct.pack("<I", len(content))
        file_block += struct.pack("<I", zlib.crc32(content) & 0xFFFFFFFF)
        file_block += name_bytes
        compressed = zlib.compress(content, 9)[2:-4]
        return b"Rar!\x1a\x07\x01\x00" + header + file_block + compressed + b"\x00\x00\x00\x00"

    def write_single_member_file(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def write_single_member_zip(self, path: Path, *, entry_name: str, payload: str | bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(entry_name, payload)

    def write_single_member_rar(self, path: Path, *, entry_name: str, payload: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self._minimal_rar5_single_file(entry_name, payload))