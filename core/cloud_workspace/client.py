"""HTTP / file transport for encrypted workspace blobs (MVP)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class CloudApiError(Exception):
    status: int
    message: str

    def __str__(self) -> str:
        return f"HTTP {self.status}: {self.message}"


class CloudWorkspaceClient:
    def __init__(self, base_url: str, api_token: str):
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict] = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        data = None
        headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Accept": "application/json",
        }
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode("utf-8")
                if not raw.strip():
                    return {}
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8")
                payload = json.loads(detail)
                msg = payload.get("error") or payload.get("detail") or detail
                if isinstance(msg, dict):
                    msg = msg.get("error") or str(msg)
            except Exception:
                msg = exc.reason or "request failed"
            raise CloudApiError(exc.code, str(msg)) from exc

    def whoami(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/auth/whoami")

    def list_workspaces(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/workspaces")

    def get_workspace(self, remote_id: str) -> Dict[str, Any]:
        try:
            return self._request("GET", f"/v1/workspaces/{remote_id}")
        except CloudApiError as exc:
            if exc.status != 404:
                raise
            for row in self.list_workspaces().get("workspaces") or []:
                if str(row.get("id") or "") == remote_id:
                    return dict(row)
            raise CloudApiError(404, "workspace not found") from exc

    def create_remote_workspace(self, name: str, description: str = "") -> Dict[str, Any]:
        return self._request(
            "POST",
            "/v1/workspaces",
            {"name": name, "description": description},
        )

    def clear_remote_snapshot(self, remote_id: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/v1/workspaces/{remote_id}/snapshot")

    def publish_team_crypto(
        self,
        remote_id: str,
        *,
        key_salt_b64: Optional[str] = None,
        passphrase_verifier: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if key_salt_b64:
            body["key_salt_b64"] = key_salt_b64
        if passphrase_verifier:
            body["passphrase_verifier"] = passphrase_verifier
        return self._request(
            "PUT",
            f"/v1/workspaces/{remote_id}/team-crypto",
            body,
        )

    def put_blob(
        self,
        remote_id: str,
        *,
        ciphertext: str,
        manifest_hash: str,
        seq: int,
        key_salt_b64: Optional[str] = None,
        passphrase_verifier: Optional[str] = None,
    ) -> Dict[str, Any]:
        body = {
            "ciphertext": ciphertext,
            "manifest_hash": manifest_hash,
            "seq": seq,
        }
        if key_salt_b64:
            body["key_salt_b64"] = key_salt_b64
        if passphrase_verifier:
            body["passphrase_verifier"] = passphrase_verifier
        return self._request("PUT", f"/v1/workspaces/{remote_id}/blob", body)

    def get_blob(self, remote_id: str) -> Dict[str, Any]:
        return self._request("GET", f"/v1/workspaces/{remote_id}/blob")

    def list_audit(self, remote_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        payload = self._request("GET", f"/v1/workspaces/{remote_id}/audit?limit={limit}")
        return list(payload.get("events") or [])


class FileCloudBackend:
    """Offline dev backend: mirrors API layout under a directory."""

    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)

    @classmethod
    def from_env(cls) -> "FileCloudBackend":
        root = os.environ.get(
            "KITTYENGAGE_FILE_BACKEND",
            os.path.expanduser("~/.kittysploit/cloud_dev_backend"),
        )
        return cls(root)