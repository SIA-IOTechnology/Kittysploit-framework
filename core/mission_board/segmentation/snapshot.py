"""Project Kubernetes list responses into a NetworkPolicy simulation snapshot."""

FORMAT = "kittysploit.kubernetes.network-policy.v1"

_RESOURCES = {
    "namespaces": "/api/v1/namespaces",
    "pods": "/api/v1/pods",
    "policies": "/apis/networking.k8s.io/v1/networkpolicies",
}


def _list_resources(client, path):
    rows = []
    params = {"limit": 500}
    seen_tokens = set()
    while True:
        result = client.get(path, params=params)
        if not result.ok:
            raise ValueError(f"{path}: {result.error or f'HTTP {result.status_code}'}")
        body = result.body
        if not isinstance(body, dict) or not isinstance(body.get("items"), list):
            raise ValueError(f"{path}: invalid list response")
        rows.extend(body["items"])
        if len(rows) > 10_000:
            raise ValueError(f"{path}: snapshot limit of 10,000 objects exceeded")
        token = (body.get("metadata") or {}).get("continue")
        if not token:
            return rows
        if token in seen_tokens:
            raise ValueError(f"{path}: repeated Kubernetes pagination token")
        seen_tokens.add(token)
        params = {"limit": 500, "continue": token}


def _pod(row):
    meta = row["metadata"]
    spec = row["spec"]
    containers = list(spec.get("containers") or [])
    containers.extend(item for item in spec.get("initContainers") or [] if item.get("restartPolicy") == "Always")
    return {
        "name": meta["name"],
        "namespace": meta["namespace"],
        "labels": meta.get("labels") or {},
        "hostNetwork": bool(spec.get("hostNetwork")),
        "ports": [port for container in containers for port in container.get("ports") or [] if port.get("name")],
    }


def collect_snapshot(client):
    """Read policy inputs with the session's current permissions."""
    data = {key: _list_resources(client, path) for key, path in _RESOURCES.items()}
    return {
        "format": FORMAT,
        "namespaces": [
            {"name": row["metadata"]["name"], "labels": row["metadata"].get("labels") or {}}
            for row in data["namespaces"]
        ],
        "pods": [_pod(row) for row in data["pods"]],
        "policies": [
            {"name": row["metadata"]["name"], "namespace": row["metadata"]["namespace"], "spec": row["spec"]}
            for row in data["policies"]
        ],
    }
