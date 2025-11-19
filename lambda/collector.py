# collector.py
# Lambda behind API Gateway HTTP API. Receives JSON alert events and forwards to EventBridge.

import json
import os
import boto3
from botocore.exceptions import ClientError

EVENT_BUS = os.environ.get("EVENT_BUS")  # ex: "<project>-bus"
SOURCE = "soar.collector"
DETAIL_TYPE = "alert"

events = boto3.client("events")

def _put_event(detail: dict):
    resp = events.put_events(
        Entries=[{
            "Source": SOURCE,
            "DetailType": DETAIL_TYPE,
            "Detail": json.dumps(detail),
            "EventBusName": EVENT_BUS
        }]
    )
    return resp

def handler(event, context):
    try:
        # Support both API Gateway HTTP API proxy and direct invocation
        if "body" in event:
            body = event["body"]
            if isinstance(body, str):
                detail = json.loads(body or "{}")
            else:
                detail = body or {}
        else:
            # direct invoke with the event as detail
            detail = event or {}

        if not isinstance(detail, dict):
            raise ValueError("Body must be a JSON object")

        # Ensure there is a minimal id for downstream S3 keying
        detail.setdefault("id", detail.get("event_id") or detail.get("uuid") or "evt-unknown")
        detail.setdefault("severity", detail.get("severity") or "info")

        print(f"[collector] id={detail.get('id')} severity={detail.get('severity')} sending to bus={EVENT_BUS}")


        resp = _put_event(detail)

        return {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"ok": True, "eventbridge_result": resp})
        }
    except (ValueError, ClientError) as e:
        return {
            "statusCode": 400,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"ok": False, "error": str(e)})
        }
