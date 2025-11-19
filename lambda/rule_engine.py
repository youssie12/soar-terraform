# rule_engine.py
# EventBridge → Lambda. Decides action:
# - If severity == "critical": publish to SNS (email) and let a separate EB rule trigger blocker
# - Else: write the event to S3 under alerts/{id}.json

import json
import os
import boto3
from botocore.exceptions import ClientError
from datetime import datetime, timezone

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
S3_BUCKET = os.environ.get("S3_BUCKET")

sns = boto3.client("sns")
s3 = boto3.client("s3")
cw = boto3.client("cloudwatch")

def _publish_email(subject: str, message: str):
    if not SNS_TOPIC_ARN:
        raise RuntimeError("SNS_TOPIC_ARN env var not set")
    return sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject, Message=message)

def _write_s3(key: str, obj: dict):
    if not S3_BUCKET:
        raise RuntimeError("S3_BUCKET env var not set")
    return s3.put_object(Bucket=S3_BUCKET, Key=key, Body=json.dumps(obj).encode("utf-8"))

def _put_alert_metric(name: str, value: float = 1.0, dimensions: list | None = None):
    if dimensions is None:
        dimensions = []
    cw.put_metric_data(
        Namespace="SOAR",
        MetricData=[{
            "MetricName": name,
            "Value": value,
            "Unit": "Count",
            "Dimensions": dimensions
        }]
    )

def handler(event, context):
    print(f"[rule] id={event.get('detail', {}).get('id')} severity={event.get('detail', {}).get('severity')} action={'email' if str(event.get('detail', {}).get('severity','')).lower()=='critical' else 's3'}")

    # EventBridge delivers the original alert under event["detail"]
    detail = event.get("detail") or {}
    severity = str(detail.get("severity", "info")).lower()
    event_id = str(detail.get("id", "evt-unknown"))
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        if severity == "critical":
            subject = f"[SOAR] CRITICAL alert: {detail.get('event','no-title')}"
            message = json.dumps({
                "received_at": now_iso,
                "alert": detail
            }, indent=2)
            _publish_email(subject, message)
        else:
            # Persist non-critical alerts to S3
            key = f"alerts/{event_id}.json"
            payload = {
                "stored_at": now_iso,
                "alert": detail
            }
            _write_s3(key, payload)

        # record a custom metric for every handled alert
        _put_alert_metric("AlertsProcessed", 1.0, [{"Name": "Severity", "Value": severity}])
        return {"status": "ok", "handled": True, "severity": severity, "id": event_id}
    except ClientError as e:
        return {"status": "error", "message": str(e), "id": event_id}


