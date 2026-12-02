#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Secret pattern extraction for CI/CD configs (class hierarchy for extension)."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Tuple

from lib.scanner.http.gitlab_ci_probe import GitlabCiProbe


class CicdSecretsScanner:
    """Base scanner — subclass to add platform-specific paths and regex rules."""

    def extract_with_patterns(
        self,
        text: str,
        patterns: Tuple[Tuple[str, str, str], ...],
        *,
        prefix: str = "",
    ) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        seen = set()
        for pattern, kind, severity in patterns:
            for match in re.finditer(pattern, text or ""):
                name = match.group(1) if match.lastindex else kind
                key = f"{prefix}{kind}:{name}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append({"kind": kind, "name": str(name), "severity": severity})
        return findings


class JenkinsCiScanner(CicdSecretsScanner):
    """Jenkinsfile and credentials-store exposure."""

    scan_paths: Tuple[str, ...] = (
        "/Jenkinsfile",
        "/script",
        "/credentials/store/system/domain/_/api/json?tree=credentials%5Bdescription,id,typeName%5D",
        "/api/json?tree=jobs%5Bname,url,color%5D",
    )
    config_markers: Tuple[str, ...] = (
        "pipeline {",
        "node {",
        "credentials(",
        "withCredentials",
        "sh '",
        'sh "',
    )
    jenkins_patterns: Tuple[Tuple[str, str, str], ...] = (
        (r"(?i)credentials\s*\(\s*['\"]([^'\"]+)['\"]", "jenkins_cred_id", "high"),
        (r"(?i)usernamePassword\s*\([^)]*password\s*:\s*['\"]([^'\"]+)", "jenkins_inline_password", "critical"),
        (r"(?i)string\s*\(\s*credentialsId\s*:\s*['\"]([^'\"]+)", "jenkins_cred_ref", "info"),
        (r"(?i)apiToken\s*[:=]\s*['\"]([^'\"]+)", "jenkins_api_token", "critical"),
    )

    def looks_like_jenkinsfile(self, text: str) -> bool:
        body = text or ""
        if "org.jenkinsci.plugins.workflow" in body or "workflowJob" in body:
            return True
        hits = sum(1 for m in self.config_markers if m in body)
        return hits >= 2

    def extract_jenkins_secrets(self, text: str, *, extra_patterns: Tuple[Tuple[str, str, str], ...] = ()) -> List[Dict[str, str]]:
        from lib.scanner.http.gitlab_ci_probe import extract_ci_secrets

        patterns = self.jenkins_patterns + extra_patterns
        findings: List[Dict[str, str]] = list(extract_ci_secrets(text or ""))
        findings.extend(self.extract_with_patterns(text, patterns))
        return findings

    def scan(self, http_request: Callable[..., Any]) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for path in self.scan_paths:
            if "api/json" in path and "credentials" in path:
                response = http_request(method="GET", path=path, allow_redirects=False, timeout=15)
                if response and int(getattr(response, "status_code", 0) or 0) == 200:
                    try:
                        payload = response.json()
                    except Exception:
                        payload = {}
                    creds = (payload.get("credentials") or []) if isinstance(payload, dict) else []
                    if creds:
                        results.append(
                            {
                                "path": path,
                                "kind": "jenkins_credential_meta",
                                "items": creds[:50],
                                "count": len(creds),
                                "severity": "high",
                            }
                        )
                continue
            response = http_request(method="GET", path=path, allow_redirects=False, timeout=10)
            if not response or int(getattr(response, "status_code", 0) or 0) != 200:
                continue
            body = str(getattr(response, "text", "") or "")
            if path.endswith("Jenkinsfile") or self.looks_like_jenkinsfile(body):
                secrets = self.extract_jenkins_secrets(body)
                results.append(
                    {
                        "path": path,
                        "kind": "jenkinsfile_exposed",
                        "secrets": secrets[:30],
                        "secret_count": len(secrets),
                        "severity": "critical"
                        if any(s.get("severity") == "critical" for s in secrets)
                        else "medium",
                    }
                )
            elif "jobs" in path and body.strip().startswith("{"):
                try:
                    data = response.json()
                    jobs = data.get("jobs") or []
                    if jobs:
                        results.append(
                            {
                                "path": path,
                                "kind": "jenkins_job_index",
                                "jobs": [j.get("name") for j in jobs[:40] if isinstance(j, dict)],
                                "count": len(jobs),
                                "severity": "info",
                            }
                        )
                except Exception:
                    pass
        return results


class GitlabCiSecretsScanner(GitlabCiProbe, CicdSecretsScanner):
    """GitLab CI scanner — inherits Gitlab path logic and Cicd pattern helpers."""


class CicdPipelineSecretsScanner:
    """Facade that delegates to platform scanners (subclass to register new platforms)."""

    platform_scanners = {
        "jenkins": JenkinsCiScanner,
        "gitlab": GitlabCiSecretsScanner,
    }

    def __init__(self):
        self._jenkins = JenkinsCiScanner()
        self._gitlab = GitlabCiSecretsScanner()

    def scanner_for(self, platform: str) -> CicdSecretsScanner | GitlabCiProbe | None:
        key = (platform or "").strip().lower()
        if key == "jenkins":
            return self._jenkins
        if key == "gitlab":
            return self._gitlab
        return self.platform_scanners.get(key, lambda: None)()


_DEFAULT_JENKINS = JenkinsCiScanner()
_DEFAULT_GITLAB = GitlabCiSecretsScanner()


def extract_jenkins_secrets(text: str) -> List[Dict[str, str]]:
    return _DEFAULT_JENKINS.extract_jenkins_secrets(text)


def scan_jenkins_ci(http_request: Callable[..., Any]) -> List[Dict[str, Any]]:
    return _DEFAULT_JENKINS.scan(http_request)


def extract_ci_secrets(text: str) -> List[Dict[str, str]]:
    return _DEFAULT_GITLAB.extract_ci_secrets(text)


def scan_gitlab_ci(http_request: Callable[..., Any]) -> List[Dict[str, Any]]:
    return _DEFAULT_GITLAB.scan(http_request)


__all__ = [
    "CicdSecretsScanner",
    "JenkinsCiScanner",
    "GitlabCiSecretsScanner",
    "CicdPipelineSecretsScanner",
    "extract_jenkins_secrets",
    "scan_jenkins_ci",
    "extract_ci_secrets",
    "scan_gitlab_ci",
]