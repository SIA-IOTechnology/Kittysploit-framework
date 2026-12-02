"""Team workspace encryption (client-held passphrase, server sees ciphertext only)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any, Union

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def new_key_salt() -> bytes:
    return secrets.token_bytes(32)


def derive_team_fernet(passphrase: str, salt: bytes, *, iterations: int = 480_000) -> Fernet:
    if not passphrase:
        raise ValueError("Team passphrase cannot be empty")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
    return Fernet(key)


def manifest_digest(manifest: dict) -> str:
    payload = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def encrypt_manifest(fernet: Fernet, manifest: dict) -> str:
    raw = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
    return fernet.encrypt(raw).decode("ascii")


def decrypt_manifest(fernet: Fernet, token: str) -> dict:
    try:
        raw = fernet.decrypt(token.encode("ascii"))
    except InvalidToken as exc:
        raise ValueError("Invalid team passphrase or corrupted blob") from exc
    return json.loads(raw.decode("utf-8"))


def encrypt_json(fernet: Fernet, data: Union[dict, list]) -> str:
    return encrypt_manifest(fernet, data if isinstance(data, dict) else {"_": data})


TEAM_PASSPHRASE_VERIFIER_MAGIC = "kittyengage:v1:team-passphrase"


def encrypt_team_passphrase_verifier(fernet: Fernet) -> str:
    return fernet.encrypt(TEAM_PASSPHRASE_VERIFIER_MAGIC.encode("utf-8")).decode("ascii")


def decrypt_team_passphrase_verifier(fernet: Fernet, token: str) -> None:
    try:
        raw = fernet.decrypt(token.encode("ascii"))
    except InvalidToken as exc:
        raise ValueError("Invalid team passphrase or corrupted verifier") from exc
    if raw.decode("utf-8") != TEAM_PASSPHRASE_VERIFIER_MAGIC:
        raise ValueError("Invalid team passphrase verifier payload")