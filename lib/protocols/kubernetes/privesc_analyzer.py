#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared RBAC privesc analysis for Kubernetes post modules."""

from __future__ import annotations

from typing import Any, Dict, List

from lib.protocols.kubernetes.kubernetes_client import KubernetesClient

PRIVESC_CHECKS = [
    {
        "id": "escalate_clusterrole",
        "name": "ClusterRole escalate / bind",
        "severity": "CRITICAL",
        "impact": "Grant cluster-admin via escalate/bind.",
        "checks": [
            ("escalate", "clusterroles", "rbac.authorization.k8s.io"),
            ("bind", "clusterroles", "rbac.authorization.k8s.io"),
            ("create", "clusterrolebindings", "rbac.authorization.k8s.io"),
        ],
    },
    {
        "id": "secrets_get",
        "name": "Secret read access",
        "severity": "HIGH",
        "impact": "Read SA tokens and app credentials.",
        "checks": [("get", "secrets", ""), ("list", "secrets", "")],
    },
    {
        "id": "pod_exec",
        "name": "Pod exec",
        "severity": "HIGH",
        "impact": "Execute inside pods.",
        "checks": [("create", "pods/exec", ""), ("get", "pods/exec", "")],
    },
    {
        "id": "tokenrequest",
        "name": "TokenRequest",
        "severity": "HIGH",
        "impact": "Mint tokens for other service accounts.",
        "checks": [("create", "serviceaccounts/token", "")],
    },
]


class K8sPrivescAnalyzer:
    """Analyze effective rules / access reviews for escalation paths."""

    def rule_allows(self, rules: List[dict], verb: str, resource: str, group: str) -> bool:
        verb = verb.lower()
        resource = resource.lower()
        group = (group or "").lower()
        for rule in rules:
            verbs = [v.lower() for v in (rule.get("verbs") or [])]
            if "*" not in verbs and verb not in verbs:
                continue
            resources = [r.lower() for r in (rule.get("resources") or [])]
            if "*" in resources or resource in resources:
                return True
            if "/" in resource:
                parent = resource.split("/", 1)[0]
                if parent in resources:
                    return True
        return False

    def analyze(
        self,
        client: KubernetesClient,
        namespace: str,
        *,
        use_access_review: bool = True,
    ) -> Dict[str, Any]:
        ns = namespace or client.namespace or "default"
        whoami = client.whoami()
        rules_status = client.self_subject_rules(ns)
        resource_rules = rules_status.get("resourceRules") or []
        paths = []
        for check in PRIVESC_CHECKS:
            matched = []
            for verb, resource, group in check["checks"]:
                if self.rule_allows(resource_rules, verb, resource, group):
                    matched.append({"verb": verb, "resource": resource, "group": group, "source": "rules"})
                elif use_access_review and client.can_i(verb, resource, namespace=ns, group=group):
                    matched.append({"verb": verb, "resource": resource, "group": group, "source": "access_review"})
            if matched:
                paths.append(
                    {
                        "id": check["id"],
                        "name": check["name"],
                        "severity": check["severity"],
                        "impact": check["impact"],
                        "matched": matched,
                    }
                )
        return {
            "whoami": whoami,
            "namespace": ns,
            "rules_count": len(resource_rules),
            "incomplete": bool(rules_status.get("incomplete")),
            "paths": paths,
        }