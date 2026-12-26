"""Review the configuration and delivery status of visible CloudTrail trails."""

import json
import re

from kittysploit import OptString, Post, SessionType, print_error, print_table, print_warning


_REGION = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+")
_TRAIL_ARN = re.compile(r"arn:[a-z0-9-]+:cloudtrail:[a-z0-9-]+:[0-9]{12}:trail/[A-Za-z0-9_.-]+")


def _state(value):
    if value is True:
        return "yes"
    return "no" if value is False else "unknown"


class Module(Post):
    __info__ = {
        "name": "AWS CloudTrail Logging Audit",
        "description": "Review visible CloudTrail destinations, validation, current logging and delivery health",
        "author": "KittySploit Team",
        "session_type": SessionType.AWS,
        "tags": ["aws", "cloudtrail", "logging", "audit"],
    }

    region = OptString("", "Region to inspect (empty uses the session default)", False)

    def _read_json(self, arguments):
        output = self.cmd_execute(f"aws cloudtrail {arguments} --output json --no-cli-pager")
        try:
            payload = json.loads(output or "")
        except (json.JSONDecodeError, TypeError):
            return None
        return payload if isinstance(payload, dict) else None

    def run(self):
        region = str(self.region or "").strip()
        if region and not _REGION.fullmatch(region):
            print_error("Invalid AWS region")
            return self.module_result(success=False, error="Invalid AWS region")

        scope = f" --region {region}" if region else ""
        listing = self._read_json(f"describe-trails --include-shadow-trails{scope}")
        trails = listing.get("trailList") if listing is not None else None
        if not isinstance(trails, list) or not all(isinstance(trail, dict) for trail in trails):
            print_error("Could not read the trail list. Check the session's AWS CLI and cloudtrail:DescribeTrails permission.")
            return self.module_result(success=False, error="CloudTrail trail list unavailable")

        rows = []
        seen = set()
        for trail in trails:
            arn = str(trail.get("TrailARN") or "")
            if arn and arn in seen:
                continue
            seen.add(arn)
            home = str(trail.get("HomeRegion") or "")
            status = None
            if _TRAIL_ARN.fullmatch(arn):
                status_region = home if _REGION.fullmatch(home) else region
                status_scope = f" --region {status_region}" if status_region else ""
                status = self._read_json(f"get-trail-status --name {arn}{status_scope}")
            status = status or {}
            delivery_error = any(status.get(key) for key in ("LatestDeliveryError", "LatestCloudWatchLogsDeliveryError"))
            rows.append({
                "name": trail.get("Name") or arn or "unknown",
                "trail_arn": arn,
                "home_region": home,
                "multi_region": _state(trail.get("IsMultiRegionTrail")),
                "validation_enabled": _state(trail.get("LogFileValidationEnabled")),
                "s3_bucket": trail.get("S3BucketName"),
                "cloudwatch_log_group": trail.get("CloudWatchLogsLogGroupArn"),
                "logging": _state(status.get("IsLogging")),
                "last_s3_delivery": status.get("LatestDeliveryTime"),
                "delivery_error_reported": delivery_error if isinstance(status.get("IsLogging"), bool) else None,
            })

        if rows:
            print_table(["Trail", "Home region", "Logging", "Validation", "Delivery error", "Destination"], [
                (row["name"], row["home_region"], row["logging"], row["validation_enabled"],
                 _state(row["delivery_error_reported"]),
                 ", ".join(filter(None, [row["s3_bucket"], "CloudWatch Logs" if row["cloudwatch_log_group"] else ""]))
                 or "unknown") for row in rows
            ])
        else:
            print_warning("No trails returned in the queried region.")
        return self.module_result(data={"queried_region": region or "session default", "trails": rows})
