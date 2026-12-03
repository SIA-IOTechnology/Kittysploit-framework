#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Create a Kubernetes CronJob for lab persistence validation (authorized clusters only)."""

from kittysploit import *
from lib.protocols.kubernetes.kubernetes_session_mixin import KubernetesSessionMixin
import json


class Module(Post, KubernetesSessionMixin):
    __info__ = {
        "name": "Kubernetes CronJob Persist",
        "description": (
            "Create a low-impact CronJob that runs a marker command on a schedule. "
            "For lab persistence testing with explicit approval."
        ),
        "author": "KittySploit Team",
        "session_type": SessionType.KUBERNETES,
        "tags": ["kubernetes", "persistence", "cronjob", "manage", "post"],
        "agent": {
            "risk": "critical",
            "approval_required": True,
            "effects": ["persistence"],
        },
    }

    name = OptString("kittysploit-lab-probe", "CronJob name", False)
    schedule = OptString("*/30 * * * *", "Cron schedule", False)
    image = OptString("busybox:1.36", "Container image", False)
    command = OptString("echo kittysploit-cronjob-probe", "Shell command in container", False)
    namespace = OptString("", "Namespace (empty = session default)", False)
    dry_run = OptBool(True, "Only print manifest, do not create", False)

    def run(self):
        client = self.open_kubernetes()
        ns = self.k8s_namespace(str(self.namespace or ""))
        cj_name = str(self.name or "kittysploit-lab-probe").strip()
        schedule = str(self.schedule or "*/30 * * * *").strip()
        image = str(self.image or "busybox:1.36").strip()
        cmd = str(self.command or "echo kittysploit-cronjob-probe").strip()

        body = {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": cj_name, "namespace": ns},
            "spec": {
                "schedule": schedule,
                "jobTemplate": {
                    "spec": {
                        "template": {
                            "spec": {
                                "restartPolicy": "OnFailure",
                                "containers": [
                                    {
                                        "name": "probe",
                                        "image": image,
                                        "command": ["/bin/sh", "-c", cmd],
                                    }
                                ],
                            }
                        }
                    }
                },
            },
        }

        print_info("=" * 80)
        print_status(f"CronJob manifest ({ns}/{cj_name})")
        print_info(json.dumps(body, indent=2)[:3000])

        if self.dry_run:
            print_warning("dry_run enabled — not creating CronJob")
            return True

        path = f"/apis/batch/v1/namespaces/{ns}/cronjobs"
        result = client.post(path, json_body=body)
        if not result.ok:
            print_error(result.error or f"HTTP {result.status_code}")
            return False
        print_success(f"CronJob created: {ns}/{cj_name}")
        return True