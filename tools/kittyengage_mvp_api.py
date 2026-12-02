#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DEPRECATED: use kittyengage-server/ (FastAPI + WebSocket) instead.

KittyEngage MVP API — local dev stub for encrypted B2B workspaces.

Stores ciphertext only; maps API tokens to actor + role.

Default tokens:
  operator-dev-token -> alice (operator)
  owner-dev-token    -> carol (owner)
  viewer-dev-token   -> bob (viewer)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


TOKENS: Dict[str, Dict[str, str]] = {
    "operator-dev-token": {"actor": "alice", "role": "operator", "org_id": "org_demo"},
    "owner-dev-token": {"actor": "carol", "role": "owner", "org_id": "org_demo"},
    "viewer-dev-token": {"actor": "bob", "role": "viewer", "org_id": "org_demo"},
}


class EngageStore:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "workspaces").mkdir(exist_ok=True)
        (self.root / "audit").mkdir(exist_ok=True)

    def _ws_dir(self, wid: str) -> Path:
        p = self.root / "workspaces" / wid
        p.mkdir(parents=True, exist_ok=True)
        return p

    def create_workspace(self, org_id: str, name: str, description: str) -> Dict[str, Any]:
        wid = uuid.uuid4().hex
        meta = {
            "id": wid,
            "org_id": org_id,
            "name": name,
            "description": description,
            "created_at": _now(),
        }
        with open(self._ws_dir(wid) / "meta.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        return meta

    def get_meta(self, wid: str) -> Optional[Dict[str, Any]]:
        path = self._ws_dir(wid) / "meta.json"
        if not path.is_file():
            return None
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def list_for_org(self, org_id: str) -> List[Dict[str, Any]]:
        root = self.root / "workspaces"
        rows: List[Dict[str, Any]] = []
        if not root.is_dir():
            return rows
        for entry in sorted(root.iterdir()):
            if not entry.is_dir():
                continue
            meta = self.get_meta(entry.name)
            if not meta or meta.get("org_id") != org_id:
                continue
            blob = self.get_blob(entry.name)
            rows.append(
                {
                    "id": entry.name,
                    "name": meta.get("name"),
                    "description": meta.get("description"),
                    "created_at": meta.get("created_at"),
                    "seq": blob.get("seq"),
                    "updated_at": blob.get("updated_at"),
                    "updated_by": blob.get("updated_by"),
                    "has_snapshot": bool(blob.get("ciphertext")),
                    "key_salt_b64": meta.get("key_salt_b64"),
                    "passphrase_verifier": meta.get("passphrase_verifier"),
                }
            )
        return rows

    def set_team_salt(self, wid: str, key_salt_b64: str) -> str:
        meta = self.get_meta(wid)
        if not meta:
            raise KeyError("workspace not found")
        if meta.get("key_salt_b64"):
            return str(meta["key_salt_b64"])
        meta["key_salt_b64"] = key_salt_b64
        with open(self._ws_dir(wid) / "meta.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        return key_salt_b64

    def set_team_crypto(
        self,
        wid: str,
        *,
        key_salt_b64: Optional[str] = None,
        passphrase_verifier: Optional[str] = None,
    ) -> Dict[str, str]:
        meta = self.get_meta(wid)
        if not meta:
            raise KeyError("workspace not found")
        if key_salt_b64 and not meta.get("key_salt_b64"):
            meta["key_salt_b64"] = key_salt_b64
        if passphrase_verifier:
            meta["passphrase_verifier"] = passphrase_verifier
        with open(self._ws_dir(wid) / "meta.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        return {
            "key_salt_b64": str(meta.get("key_salt_b64") or ""),
            "passphrase_verifier": str(meta.get("passphrase_verifier") or ""),
        }

    def put_blob(
        self,
        wid: str,
        *,
        actor: str,
        role: str,
        ciphertext: str,
        manifest_hash: str,
        seq: int,
        key_salt_b64: Optional[str] = None,
        passphrase_verifier: Optional[str] = None,
    ) -> Dict[str, Any]:
        if role not in ("owner", "operator"):
            raise PermissionError("insufficient role")
        if key_salt_b64 or passphrase_verifier:
            self.set_team_crypto(
                wid,
                key_salt_b64=key_salt_b64,
                passphrase_verifier=passphrase_verifier,
            )
        body = {
            "ciphertext": ciphertext,
            "manifest_hash": manifest_hash,
            "seq": seq,
            "updated_at": _now(),
            "updated_by": actor,
        }
        with open(self._ws_dir(wid) / "blob.json", "w", encoding="utf-8") as f:
            json.dump(body, f, indent=2)
        self._audit(wid, "blob_updated", actor, {"seq": seq, "manifest_hash": manifest_hash})
        return body

    def get_blob(self, wid: str) -> Dict[str, Any]:
        path = self._ws_dir(wid) / "blob.json"
        if not path.is_file():
            return {}
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def clear_team_snapshot(self, wid: str) -> None:
        meta = self.get_meta(wid)
        if not meta:
            raise KeyError("workspace not found")
        blob_path = self._ws_dir(wid) / "blob.json"
        if blob_path.is_file():
            blob_path.unlink()
        meta.pop("key_salt_b64", None)
        meta.pop("passphrase_verifier", None)
        with open(self._ws_dir(wid) / "meta.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)

    def _audit(self, wid: str, event: str, actor: str, payload: dict) -> None:
        path = self.root / "audit" / f"{wid}.jsonl"
        record = {"timestamp": _now(), "actor": actor, "event": event, "payload": payload}
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def read_audit(self, wid: str, limit: int) -> List[Dict[str, Any]]:
        path = self.root / "audit" / f"{wid}.jsonl"
        if not path.is_file():
            return []
        lines = path.read_text(encoding="utf-8").splitlines()
        out: List[Dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out


class Handler(BaseHTTPRequestHandler):
    store: EngageStore = None  # type: ignore

    def log_message(self, fmt, *args):
        return

    def _auth(self) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
        header = self.headers.get("Authorization") or ""
        m = re.match(r"Bearer\s+(.+)", header, re.I)
        if not m:
            return None, "missing bearer token"
        token = m.group(1).strip()
        user = TOKENS.get(token)
        if not user:
            return None, "invalid token"
        return user, None

    def _json(self, code: int, payload: Any) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        body = self.rfile.read(length).decode("utf-8")
        return json.loads(body) if body.strip() else {}

    def do_GET(self):
        user, err = self._auth()
        if err:
            return self._json(401, {"error": err})
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/v1/auth/whoami":
            return self._json(200, user)

        if path == "/v1/workspaces":
            items = self.store.list_for_org(user["org_id"])
            return self._json(
                200,
                {
                    "org_id": user["org_id"],
                    "actor": user["actor"],
                    "role": user["role"],
                    "workspaces": items,
                },
            )

        m = re.match(r"^/v1/workspaces/([a-f0-9]+)$", path)
        if m:
            wid = m.group(1)
            meta = self.store.get_meta(wid)
            if not meta or meta.get("org_id") != user["org_id"]:
                return self._json(404, {"error": "workspace not found"})
            blob = self.store.get_blob(wid)
            return self._json(
                200,
                {
                    **meta,
                    "has_snapshot": bool(blob.get("ciphertext")),
                    "seq": blob.get("seq"),
                    "updated_at": blob.get("updated_at"),
                    "updated_by": blob.get("updated_by"),
                },
            )

        m = re.match(r"^/v1/workspaces/([a-f0-9]+)/blob$", path)
        if m:
            wid = m.group(1)
            blob = self.store.get_blob(wid)
            if not blob:
                return self._json(404, {"error": "no snapshot"})
            return self._json(200, blob)

        m = re.match(r"^/v1/workspaces/([a-f0-9]+)/audit$", path)
        if m:
            wid = m.group(1)
            qs = parse_qs(parsed.query)
            limit = int((qs.get("limit") or ["50"])[0])
            return self._json(200, {"events": self.store.read_audit(wid, limit)})

        return self._json(404, {"error": "not found"})

    def do_PUT(self):
        user, err = self._auth()
        if err:
            return self._json(401, {"error": err})
        parsed = urlparse(self.path)
        m = re.match(r"^/v1/workspaces/([a-f0-9]+)/team-crypto$", parsed.path)
        if m:
            wid = m.group(1)
            if user["role"] not in ("owner", "operator"):
                return self._json(403, {"error": "insufficient role"})
            data = self._read_json()
            salt = (data.get("key_salt_b64") or "").strip()
            verifier = (data.get("passphrase_verifier") or "").strip()
            if not salt and not verifier:
                return self._json(400, {"error": "key_salt_b64 or passphrase_verifier required"})
            try:
                published = self.store.set_team_crypto(
                    wid,
                    key_salt_b64=salt or None,
                    passphrase_verifier=verifier or None,
                )
            except KeyError:
                return self._json(404, {"error": "workspace not found"})
            return self._json(200, published)

        m = re.match(r"^/v1/workspaces/([a-f0-9]+)/blob$", parsed.path)
        if not m:
            return self._json(404, {"error": "not found"})
        wid = m.group(1)
        data = self._read_json()
        try:
            out = self.store.put_blob(
                wid,
                actor=user["actor"],
                role=user["role"],
                ciphertext=data.get("ciphertext") or "",
                manifest_hash=data.get("manifest_hash") or "",
                seq=int(data.get("seq") or 0),
                key_salt_b64=(data.get("key_salt_b64") or None),
                passphrase_verifier=(data.get("passphrase_verifier") or None),
            )
        except PermissionError as exc:
            return self._json(403, {"error": str(exc)})
        return self._json(200, out)

    def do_DELETE(self):
        user, err = self._auth()
        if err:
            return self._json(401, {"error": err})
        parsed = urlparse(self.path)
        m = re.match(r"^/v1/workspaces/([a-f0-9]+)/snapshot$", parsed.path)
        if not m:
            return self._json(404, {"error": "not found"})
        wid = m.group(1)
        if user["role"] not in ("owner", "operator"):
            return self._json(403, {"error": "insufficient role"})
        try:
            self.store.clear_team_snapshot(wid)
        except KeyError:
            return self._json(404, {"error": "workspace not found"})
        return self._json(200, {"cleared": True})

    def do_POST(self):
        user, err = self._auth()
        if err:
            return self._json(401, {"error": err})
        parsed = urlparse(self.path)
        if parsed.path != "/v1/workspaces":
            return self._json(404, {"error": "not found"})
        if user["role"] not in ("owner", "operator"):
            return self._json(403, {"error": "insufficient role"})
        data = self._read_json()
        name = (data.get("name") or "engagement").strip()
        meta = self.store.create_workspace(
            user["org_id"],
            name,
            (data.get("description") or "").strip(),
        )
        self.store._audit(meta["id"], "workspace_created", user["actor"], {"name": name})
        return self._json(201, meta)


def main() -> None:
    parser = argparse.ArgumentParser(description="KittyEngage MVP API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8791)
    parser.add_argument(
        "--data-dir",
        default=os.environ.get(
            "KITTYENGAGE_DATA_DIR",
            os.path.expanduser("~/.kittysploit/kittyengage_server"),
        ),
    )
    args = parser.parse_args()
    store = EngageStore(Path(args.data_dir))
    Handler.store = store
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"KittyEngage MVP API on http://{args.host}:{args.port}  data={args.data_dir}")
    print("Tokens: operator-dev-token | owner-dev-token | viewer-dev-token")
    print("Ctrl+C to stop")

    shutting_down = threading.Event()

    def _request_stop(signum: int, _frame) -> None:
        if shutting_down.is_set():
            return
        shutting_down.set()
        print("\nStopping KittyEngage MVP API...", flush=True)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _request_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _request_stop)

    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        if not shutting_down.is_set():
            print("\nStopping KittyEngage MVP API...", flush=True)
            httpd.shutdown()
    finally:
        httpd.server_close()
        print("KittyEngage MVP API stopped.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("\nKittyEngage MVP API stopped.", flush=True)
        sys.exit(0)