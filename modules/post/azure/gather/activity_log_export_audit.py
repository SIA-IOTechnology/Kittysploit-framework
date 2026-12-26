"""Review subscription-level Azure Activity Log export settings."""

from urllib.parse import urlsplit
from uuid import UUID

from kittysploit import Post, SessionType, print_error, print_table, print_warning
from lib.post.azure import AzurePostMixin


_DESTINATIONS = {
    "workspaceId": "Log Analytics",
    "storageAccountId": "Storage",
    "eventHubAuthorizationRuleId": "Event Hubs",
    "serviceBusRuleId": "Service Bus",
    "marketplacePartnerId": "Partner",
}


class Module(Post, AzurePostMixin):
    __info__ = {
        "name": "Azure Activity Log Export Audit",
        "description": "Review enabled subscription Activity Log categories and configured export destinations",
        "author": "KittySploit Team",
        "session_type": SessionType.AZURE_RUN_COMMAND,
        "tags": ["azure", "activity-log", "logging", "audit"],
    }

    def _read_settings(self, subscription):
        path = f"/subscriptions/{subscription}/providers/Microsoft.Insights/diagnosticSettings"
        url = f"https://management.azure.com{path}?api-version=2021-05-01-preview"
        settings = []
        seen = set()
        while url:
            address = urlsplit(url)
            if (address.scheme != "https" or address.netloc != "management.azure.com"
                or address.path.lower() != path.lower() or url in seen):
                raise ValueError("Invalid Activity Log pagination URL")
            seen.add(url)
            result = self.arm_request("GET", url)
            if not result.get("ok"):
                raise RuntimeError(f"Azure diagnostics request failed (HTTP {result.get('status') or 'unavailable'}).")
            body = result.get("body")
            if not isinstance(body, dict) or not isinstance(body.get("value"), list):
                raise ValueError("Invalid Azure diagnostic settings response")
            settings.extend(body["value"])
            url = body.get("nextLink") or ""
        return settings

    def run(self):
        try:
            subscription = str(UUID(self._azure_subscription_id()))
            settings = self._read_settings(subscription)
        except Exception as exc:
            print_error(f"Activity Log export audit failed: {exc}")
            return self.module_result(success=False, error="Activity Log export settings unavailable")

        rows = []
        for setting in settings:
            props = setting.get("properties") or {}
            enabled = sorted({
                log.get("category") or log.get("categoryGroup") or "unknown category"
                for log in props.get("logs") or [] if log.get("enabled") is True
            })
            destinations = {
                name: props[field] for field, name in _DESTINATIONS.items() if props.get(field)
            }
            rows.append({"name": setting.get("name") or "unknown", "enabled_logs": enabled,
                         "destinations": destinations, "export_configured": bool(enabled and destinations)})

        if rows:
            print_table(["Setting", "Enabled logs", "Destinations"], [
                (row["name"], ", ".join(row["enabled_logs"]) or "none", ", ".join(row["destinations"]) or "none")
                for row in rows
            ])
        else:
            print_warning("No subscription Activity Log export settings returned.")
        return self.module_result(data={"subscription_id": subscription, "settings": rows})
