#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP clients for CI/CD platforms (class hierarchy)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Type
from urllib.parse import quote, urljoin

import requests


class CicdApiClientBase:
    """Base REST client — subclass per platform (Jenkins, GitLab, GitHub)."""

    platform_name: str = "generic"

    def __init__(
        self,
        base_url: str,
        platform: str = "",
        token: str = "",
        username: str = "",
        password: str = "",
        verify_ssl: bool = True,
        timeout: int = 20,
    ):
        self.base_url = (base_url or "").rstrip("/") + "/"
        self.platform = (platform or self.platform_name).strip().lower()
        self.timeout = timeout
        self.token = (token or "").strip()
        self.username = (username or "").strip()
        self.password = password or ""
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.session.headers.setdefault("User-Agent", "KittySploit-CICD/1.0")
        self.configure_auth()

    def configure_auth(self) -> None:
        """Override in subclasses to set headers or basic auth."""

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[dict] = None,
        allow_redirects: bool = False,
    ) -> requests.Response:
        url = urljoin(self.base_url, path.lstrip("/"))
        return self.session.request(
            method.upper(),
            url,
            json=json_body,
            timeout=self.timeout,
            allow_redirects=allow_redirects,
        )

    def http_request(
        self,
        method: str = "GET",
        path: str = "/",
        allow_redirects: bool = False,
        timeout: int = 0,
        **kwargs,
    ) -> requests.Response:
        _ = kwargs
        _ = timeout or self.timeout
        return self.request(method, path, allow_redirects=allow_redirects)

    def ping(self) -> Dict[str, Any]:
        raise NotImplementedError

    @classmethod
    def for_platform(cls, platform: str, **kwargs) -> "CicdApiClientBase":
        impl = _PLATFORM_CLIENTS.get((platform or "").strip().lower(), cls)
        return impl(platform=platform, **kwargs)


class JenkinsApiClient(CicdApiClientBase):
    platform_name = "jenkins"

    def configure_auth(self) -> None:
        if self.username and self.password:
            self.session.auth = (self.username, self.password)
        elif self.token:
            self.session.headers["Authorization"] = f"Bearer {self.token}"

    def ping(self) -> Dict[str, Any]:
        r = self.request("GET", "/api/json")
        return {"ok": r.status_code == 200, "status": r.status_code, "body": r.text[:200]}

    def csrf_crumb(self) -> Dict[str, str]:
        r = self.request("GET", "/crumbIssuer/api/json")
        if r.status_code != 200:
            return {}
        try:
            data = r.json()
        except Exception:
            return {}
        return {
            "crumbRequestField": str(data.get("crumbRequestField") or ""),
            "crumb": str(data.get("crumb") or ""),
        }

    def list_credential_store(self) -> List[Dict[str, Any]]:
        path = (
            "/credentials/store/system/domain/_/"
            "api/json?tree=credentials[credentials[id,typeName,description,displayName]]"
        )
        r = self.request("GET", path, allow_redirects=False)
        if r.status_code != 200:
            return []
        try:
            data = r.json()
        except Exception:
            return []
        rows: List[Dict[str, Any]] = []
        for block in data.get("credentials") or []:
            if isinstance(block, dict):
                rows.extend(block.get("credentials") or [])
        return rows

    def list_jobs(self, max_items: int = 40) -> List[Dict[str, Any]]:
        r = self.request(
            "GET",
            f"/api/json?tree=jobs[name,url,color,_class]&depth=1",
        )
        if r.status_code != 200:
            return []
        try:
            jobs = r.json().get("jobs") or []
            return jobs[: max(1, int(max_items))]
        except Exception:
            return []

    def job_config_snippet(self, job_url: str, limit: int = 4000) -> str:
        url = job_url.rstrip("/") + "/config.xml"
        r = self.request("GET", url)
        if r.status_code != 200:
            return ""
        return (r.text or "")[:limit]

    def run_script_console(self, script: str) -> Dict[str, Any]:
        crumb = self.csrf_crumb()
        data = {"script": script}
        headers = {}
        field = crumb.get("crumbRequestField")
        value = crumb.get("crumb")
        if field and value:
            headers[field] = value
        url = urljoin(self.base_url, "scriptText")
        resp = self.session.post(
            url,
            data=data,
            headers=headers,
            timeout=self.timeout,
            allow_redirects=False,
        )
        return {
            "status": resp.status_code,
            "output": (resp.text or "")[:8000],
            "ok": resp.status_code == 200,
        }


class GitlabApiClient(CicdApiClientBase):
    platform_name = "gitlab"

    def configure_auth(self) -> None:
        if self.token:
            self.session.headers["PRIVATE-TOKEN"] = self.token

    def ping(self) -> Dict[str, Any]:
        r = self.request("GET", "/api/v4/user")
        if r.status_code == 200:
            try:
                return {"ok": True, "user": r.json()}
            except Exception:
                return {"ok": True, "status": r.status_code}
        r2 = self.request("GET", "/api/v4/version")
        return {"ok": r2.status_code == 200, "status": r2.status_code, "body": r2.text[:200]}

    def list_projects(self, max_items: int = 30) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v4/projects?membership=true&per_page={max(1, max_items)}")
        if r.status_code != 200:
            return []
        try:
            data = r.json()
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def project_variables(self, project_id: int) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v4/projects/{project_id}/variables")
        if r.status_code != 200:
            return []
        try:
            data = r.json()
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def repository_file(self, project_id: int, file_path: str, ref: str = "main") -> str:
        encoded = quote(file_path, safe="")
        r = self.request(
            "GET",
            f"/api/v4/projects/{project_id}/repository/files/{encoded}?ref={ref}",
        )
        if r.status_code != 200:
            r = self.request(
                "GET",
                f"/api/v4/projects/{project_id}/repository/files/{encoded}?ref=master",
            )
        if r.status_code != 200:
            return ""
        try:
            import base64

            payload = r.json()
            raw = payload.get("content") or ""
            return base64.b64decode(raw).decode("utf-8", errors="replace")
        except Exception:
            return ""

    def list_project_runners(self, project_id: int) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v4/projects/{project_id}/runners")
        if r.status_code != 200:
            return []
        try:
            data = r.json()
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def list_group_runners(self, group_id: int) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v4/groups/{group_id}/runners")
        if r.status_code != 200:
            return []
        try:
            data = r.json()
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def trigger_pipeline(
        self,
        project_id: int,
        ref: str,
        trigger_token: str,
        *,
        variables: Optional[dict] = None,
    ) -> Dict[str, Any]:
        body = {"token": trigger_token, "ref": ref}
        if variables:
            body["variables"] = variables
        r = self.request(
            "POST",
            f"/api/v4/projects/{project_id}/trigger/pipeline",
            json_body=body,
        )
        try:
            payload = r.json() if r.text else {}
        except Exception:
            payload = {"raw": r.text[:2000]}
        return {"status": r.status_code, "ok": r.status_code in (200, 201), "body": payload}

    def list_registry_repositories(self, project_id: int) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/api/v4/projects/{project_id}/registry/repositories")
        if r.status_code != 200:
            return []
        try:
            data = r.json()
            return data if isinstance(data, list) else []
        except Exception:
            return []

    # Backward-compatible aliases
    list_gitlab_projects = list_projects
    gitlab_project_variables = project_variables
    gitlab_file = repository_file


class GithubApiClient(CicdApiClientBase):
    platform_name = "github"

    def configure_auth(self) -> None:
        if self.token:
            self.session.headers["Authorization"] = f"Bearer {self.token}"
            self.session.headers["Accept"] = "application/vnd.github+json"

    def ping(self) -> Dict[str, Any]:
        r = self.request("GET", "/user")
        if r.status_code == 200:
            try:
                return {"ok": True, "user": r.json()}
            except Exception:
                return {"ok": True}
        r2 = self.request("GET", "/")
        return {"ok": r2.status_code == 200, "status": r2.status_code}

    def list_repos(self, max_items: int = 30) -> List[Dict[str, Any]]:
        r = self.request("GET", f"/user/repos?per_page={max(1, max_items)}")
        if r.status_code != 200:
            return []
        try:
            data = r.json()
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def workflow_files(self, owner: str, repo: str) -> List[str]:
        paths: List[str] = []
        r = self.request("GET", f"/repos/{owner}/{repo}/contents/.github/workflows")
        if r.status_code != 200:
            return paths
        try:
            for item in r.json():
                if isinstance(item, dict) and item.get("type") == "file":
                    paths.append(str(item.get("path") or ""))
        except Exception:
            pass
        return paths

    def file_contents(self, owner: str, repo: str, path: str) -> str:
        r = self.request("GET", f"/repos/{owner}/{repo}/contents/{path.lstrip('/')}")
        if r.status_code != 200:
            return ""
        try:
            import base64

            payload = r.json()
            raw = payload.get("content") or ""
            return base64.b64decode(raw).decode("utf-8", errors="replace")
        except Exception:
            return ""

    github_repos = list_repos
    github_workflow_files = workflow_files
    github_file_raw = file_contents


_PLATFORM_CLIENTS: Dict[str, Type[CicdApiClientBase]] = {
    "jenkins": JenkinsApiClient,
    "gitlab": GitlabApiClient,
    "github": GithubApiClient,
}


# Backward-compatible factory name (returns a platform-specific subclass instance).
CicdApiClient = CicdApiClientBase


__all__ = [
    "CicdApiClientBase",
    "CicdApiClient",
    "JenkinsApiClient",
    "GitlabApiClient",
    "GithubApiClient",
]