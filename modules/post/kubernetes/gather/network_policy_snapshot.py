"""Export an inventory for the offline Kubernetes NetworkPolicy simulator."""

import json
from pathlib import Path

from core.mission_board.segmentation.snapshot import collect_snapshot
from kittysploit import OptString, Post, SessionType, print_error, print_success
from lib.protocols.kubernetes.kubernetes_session_mixin import KubernetesSessionMixin


class Module(Post, KubernetesSessionMixin):
    __info__ = {
        "name": "Kubernetes Network Policy Snapshot",
        "description": "Export pod labels, namespace labels and NetworkPolicies for offline segmentation review",
        "author": "KittySploit Team",
        "version": "1.0.0",
        "session_type": SessionType.KUBERNETES,
        "tags": ["kubernetes", "gather", "networkpolicy", "segmentation"],
    }

    output = OptString("network-policy-snapshot.json", "New JSON snapshot file", True)

    def run(self):
        destination = Path(str(self.output)).expanduser()
        if destination.exists():
            print_error(f"Choose a new output file. Already exists: {destination}")
            return False
        try:
            snapshot = collect_snapshot(self.open_kubernetes())
            payload = json.dumps(snapshot, ensure_ascii=False, indent=2)
            with destination.open("x", encoding="utf-8") as handle:
                handle.write(payload + "\n")
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            print_error(f"Snapshot export failed: {exc}")
            return False
        print_success(f"Saved {destination.resolve()}. Open with python -m core.mission_board.segmentation")
        return True
