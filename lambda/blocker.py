# blocker.py
# EventBridge rule triggers this for alerts that contain "src_ip".
# It adds the offending IP to an AWS WAFv2 IPSet (block list).

import os
import ipaddress
import boto3
from botocore.exceptions import ClientError

wafv2 = boto3.client("wafv2")
cw = boto3.client("cloudwatch")

# Required env vars (set in Terraform)
IP_SET_ID   = os.environ.get("IP_SET_ID")     # e.g., "a1b2c3d4-..." (WAFv2 IPSet id)
IP_SET_NAME = os.environ.get("IP_SET_NAME")   # e.g., "soar-blocklist"
WAF_SCOPE   = os.environ.get("WAF_SCOPE", "REGIONAL")  # "REGIONAL" for ALB, "CLOUDFRONT" otherwise

def _metric_blocked_ip():
    cw.put_metric_data(
        Namespace="SOAR",
        MetricData=[{
            "MetricName": "BlockedIPs",
            "Value": 1.0,
            "Unit": "Count"
        }]
    )

def handler(event, context):
    detail = event.get("detail") or {}
    ip = str(detail.get("src_ip", "")).strip()

    print(f"[blocker] src_ip={ip} waf_scope={WAF_SCOPE} ip_set_name={IP_SET_NAME} ip_set_id={IP_SET_ID}")

    if not (IP_SET_ID and IP_SET_NAME):
        return {"status": "error", "reason": "Missing IP_SET_ID or IP_SET_NAME env var"}

    # Validate IPv4/IPv6; we’ll normalize to /32 or /128
    try:
        parsed = ipaddress.ip_address(ip)
    except Exception:
        return {"status": "skipped", "reason": "invalid_or_missing_src_ip", "src_ip": ip}

    cidr = f"{ip}/32" if parsed.version == 4 else f"{ip}/128"

    try:
        # Read current addresses + lock token
        resp = wafv2.get_ip_set(Name=IP_SET_NAME, Scope=WAF_SCOPE, Id=IP_SET_ID)
        lock_token = resp["LockToken"]
        addresses = set(resp["IPSet"]["Addresses"])

        if cidr in addresses:
            action = "already_present"
        else:
            addresses.add(cidr)
            wafv2.update_ip_set(
                Name=IP_SET_NAME,
                Scope=WAF_SCOPE,
                Id=IP_SET_ID,
                Addresses=sorted(addresses),
                LockToken=lock_token
            )
            action = "added_to_ipset"
            _metric_blocked_ip()

        return {"status": "blocked", "src_ip": ip, "action": action, "ipset": IP_SET_NAME}

    except ClientError as e:
        return {"status": "error", "reason": str(e), "src_ip": ip}
