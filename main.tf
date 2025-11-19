# --- Look up existing WAF IP set by name (must already exist) ---
data "aws_wafv2_ip_set" "soar_blocklist" {
  name  = "soar-blocklist"   # EXACT name from your waf.tf
  scope = "REGIONAL"         # ALB = REGIONAL
}

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
  }
}

provider "aws" {
  region = var.region
}

# -------- Identifiers --------
locals {
  bus_name     = "${var.project}-bus"
  s3_bucket    = "${var.project}-incidents-${random_id.suffix.hex}"
  collector_fn = "${var.project}-collector"
  rule_fn      = "${var.project}-rule-engine"
  blocker_fn   = "${var.project}-blocker"
  api_name     = "${var.project}-collector-api"
  stage_name   = "v1"
  sns_topic    = "${var.project}-alerts"
}

resource "random_id" "suffix" {
  byte_length = 3
}

# -------- S3 for non-critical alerts --------
resource "aws_s3_bucket" "soar_incidents" {
  bucket        = local.s3_bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "soar_incidents" {
  bucket                  = aws_s3_bucket.soar_incidents.id
  block_public_acls       = true
  block_public_policy     = true
  restrict_public_buckets = true
  ignore_public_acls      = true
}

# -------- EventBridge Bus --------
resource "aws_cloudwatch_event_bus" "soar" {
  name = local.bus_name
}

# -------- SNS Alerts --------
resource "aws_sns_topic" "alerts" {
  name = local.sns_topic
}

# Email subscription (remember to confirm the email)
locals {
  alert_email = trimspace(var.alert_email)
}

resource "aws_sns_topic_subscription" "alerts_email_sub" {
  count     = can(regex("^\\S+@\\S+\\.\\S+$", local.alert_email)) ? 1 : 0
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = local.alert_email
}

# -------- IAM: Lambda assume role --------
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

# -------- IAM: Collector role --------
resource "aws_iam_role" "collector_role" {
  name               = "${var.project}-collector-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "collector_policy" {
  role = aws_iam_role.collector_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect   = "Allow",
        Action   = ["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["events:PutEvents"],
        Resource = aws_cloudwatch_event_bus.soar.arn
      },
      {
        Effect   = "Allow",
        Action   = ["ec2:CreateNetworkInterface","ec2:DescribeNetworkInterfaces","ec2:DeleteNetworkInterface"],
        Resource = "*"
      }
    ]
  })
}

# -------- IAM: Rule engine role --------
resource "aws_iam_role" "rule_role" {
  name               = "${var.project}-rule-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "rule_policy" {
  role = aws_iam_role.rule_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect   = "Allow",
        Action   = ["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["sns:Publish"],
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Effect   = "Allow",
        Action   = ["s3:PutObject"],
        Resource = ["${aws_s3_bucket.soar_incidents.arn}/*"]
      },
      {
        Effect   = "Allow",
        Action   = ["cloudwatch:PutMetricData"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["ec2:CreateNetworkInterface","ec2:DescribeNetworkInterfaces","ec2:DeleteNetworkInterface"],
        Resource = "*"
      }
    ]
  })
}

# -------- IAM: Blocker role --------
resource "aws_iam_role" "blocker_role" {
  name               = "${var.project}-blocker-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

# Base blocker policy: logs/ENI/metrics (no SG edits; blocker updates WAF IP set)
resource "aws_iam_role_policy" "blocker_policy" {
  role = aws_iam_role.blocker_role.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect   = "Allow",
        Action   = ["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["ec2:CreateNetworkInterface","ec2:DescribeNetworkInterfaces","ec2:DeleteNetworkInterface"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["cloudwatch:PutMetricData"],
        Resource = "*"
      }
    ]
  })
}

# Allow WAFv2 IPSet Get/Update using looked-up ARN (no input vars)
data "aws_iam_policy_document" "waf_ipset_rw_doc" {
  statement {
    sid     = "WafIpSetRW"
    effect  = "Allow"
    actions = ["wafv2:GetIPSet","wafv2:UpdateIPSet"]
    resources = [data.aws_wafv2_ip_set.soar_blocklist.arn]
  }
}

resource "aws_iam_policy" "waf_ipset_rw" {
  name        = "waf-ipset-rw"
  description = "Allow Get/Update on the SOAR WAF IP set"
  policy      = data.aws_iam_policy_document.waf_ipset_rw_doc.json
}

resource "aws_iam_role_policy_attachment" "blocker_waf_attach" {
  role       = aws_iam_role.blocker_role.name
  policy_arn = aws_iam_policy.waf_ipset_rw.arn
}

# -------- Archive Lambda sources --------
data "archive_file" "collector_zip" {
  type                    = "zip"
  source_content_filename = "collector.py"
  output_path             = "${path.module}/collector.zip"
  source_content          = <<-PY
    import json, os, boto3
    from botocore.exceptions import ClientError
    EVENT_BUS = os.environ.get("EVENT_BUS")
    SOURCE = "soar.collector"; DETAIL_TYPE = "alert"
    events = boto3.client("events")
    def _put_event(detail: dict):
        return events.put_events(Entries=[{
            "Source": SOURCE, "DetailType": DETAIL_TYPE,
            "Detail": json.dumps(detail), "EventBusName": EVENT_BUS
        }])
    def handler(event, context):
        try:
            if "body" in event:
                body = event["body"]
                detail = json.loads(body or "{}") if isinstance(body, str) else (body or {})
            else:
                detail = event or {}
            if not isinstance(detail, dict):
                raise ValueError("Body must be a JSON object")
            detail.setdefault("id", detail.get("event_id") or detail.get("uuid") or "evt-unknown")
            detail.setdefault("severity", detail.get("severity") or "info")
            resp = _put_event(detail)
            return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
                    "body": json.dumps({"ok": True, "eventbridge_result": resp})}
        except (ValueError, ClientError) as e:
            return {"statusCode": 400, "headers": {"Content-Type": "application/json"},
                    "body": json.dumps({"ok": False, "error": str(e)})}
  PY
}

data "archive_file" "rule_zip" {
  type                    = "zip"
  source_content_filename = "rule_engine.py"
  output_path             = "${path.module}/rule_engine.zip"
  source_content          = <<-PY
    import json, os, boto3
    from botocore.exceptions import ClientError
    from datetime import datetime, timezone
    SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
    S3_BUCKET = os.environ.get("S3_BUCKET")
    sns = boto3.client("sns"); s3 = boto3.client("s3")
    def _publish_email(subject: str, message: str):
        if not SNS_TOPIC_ARN: raise RuntimeError("SNS_TOPIC_ARN env var not set")
        return sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject, Message=message)
    def _write_s3(key: str, obj: dict):
        if not S3_BUCKET: raise RuntimeError("S3_BUCKET env var not set")
        return s3.put_object(Bucket=S3_BUCKET, Key=key, Body=json.dumps(obj).encode("utf-8"))
    def handler(event, context):
        detail = event.get("detail") or {}
        severity = str(detail.get("severity", "info")).lower()
        event_id = str(detail.get("id", "evt-unknown"))
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            if severity == "critical":
                subject = f"[SOAR] CRITICAL alert: {detail.get('event','no-title')}"
                message = json.dumps({"received_at": now_iso, "alert": detail}, indent=2)
                _publish_email(subject, message)
            else:
                key = f"alerts/{event_id}.json"
                payload = {"stored_at": now_iso, "alert": detail}
                _write_s3(key, payload)
            return {"status": "ok", "handled": True, "severity": severity, "id": event_id}
        except ClientError as e:
            return {"status": "error", "message": str(e), "id": event_id}
  PY
}

# Blocker (adds offending IP to WAFv2 IP set)
data "archive_file" "blocker_zip" {
  type                    = "zip"
  source_content_filename = "blocker.py"
  output_path             = "${path.module}/blocker.zip"
  source_content          = <<-PY
    import os, ipaddress, boto3
    from botocore.exceptions import ClientError

    wafv2 = boto3.client("wafv2")
    cw = boto3.client("cloudwatch")

    IP_SET_ID   = os.environ.get("IP_SET_ID")
    IP_SET_NAME = os.environ.get("IP_SET_NAME")
    WAF_SCOPE   = os.environ.get("WAF_SCOPE", "REGIONAL")

    def _metric():
        try:
          cw.put_metric_data(Namespace="SOAR",
                             MetricData=[{"MetricName":"BlockedIPs","Value":1.0,"Unit":"Count"}])
        except Exception:
          pass

    def handler(event, context):
        detail = event.get("detail") or {}
        ip = str(detail.get("src_ip","")).strip()

        if not (IP_SET_ID and IP_SET_NAME):
            return {"status":"error","reason":"Missing IP_SET_ID or IP_SET_NAME"}

        try:
            parsed = ipaddress.ip_address(ip)
        except Exception:
            return {"status":"skipped","reason":"invalid_or_missing_src_ip","src_ip":ip}

        cidr = f"{ip}/32" if parsed.version == 4 else f"{ip}/128"

        try:
            resp = wafv2.get_ip_set(Name=IP_SET_NAME, Scope=WAF_SCOPE, Id=IP_SET_ID)
            lock = resp["LockToken"]
            addrs = set(resp["IPSet"]["Addresses"])

            if cidr in addrs:
                return {"status":"blocked","action":"already_present","src_ip":ip,"ipset":IP_SET_NAME}

            addrs.add(cidr)
            wafv2.update_ip_set(Name=IP_SET_NAME, Scope=WAF_SCOPE, Id=IP_SET_ID,
                                Addresses=sorted(addrs), LockToken=lock)
            _metric()
            return {"status":"blocked","action":"added_to_ipset","src_ip":ip,"ipset":IP_SET_NAME}
        except ClientError as e:
            return {"status":"error","reason":str(e),"src_ip":ip}
  PY
}

# -------- Lambda Functions (inside your VPC) --------
resource "aws_lambda_function" "collector" {
  function_name    = local.collector_fn
  role             = aws_iam_role.collector_role.arn
  handler          = "collector.handler"
  runtime          = "python3.11"
  filename         = data.archive_file.collector_zip.output_path
  source_code_hash = data.archive_file.collector_zip.output_base64sha256
  timeout          = var.lambda_timeout

  environment {
    variables = {
      EVENT_BUS = aws_cloudwatch_event_bus.soar.name
    }
  }

  vpc_config {
    subnet_ids         = var.lambda_subnet_ids
    security_group_ids = [var.lambda_security_group_id]
  }
}

resource "aws_lambda_function" "rule_engine" {
  function_name    = local.rule_fn
  role             = aws_iam_role.rule_role.arn
  handler          = "rule_engine.handler"
  runtime          = "python3.11"
  filename         = data.archive_file.rule_zip.output_path
  source_code_hash = data.archive_file.rule_zip.output_base64sha256
  timeout          = var.lambda_timeout

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
      S3_BUCKET     = aws_s3_bucket.soar_incidents.bucket
    }
  }

  vpc_config {
    subnet_ids         = var.lambda_subnet_ids
    security_group_ids = [var.lambda_security_group_id]
  }
}

resource "aws_lambda_function" "blocker" {
  function_name    = local.blocker_fn
  role             = aws_iam_role.blocker_role.arn
  handler          = "blocker.handler"
  runtime          = "python3.11"
  filename         = data.archive_file.blocker_zip.output_path
  source_code_hash = data.archive_file.blocker_zip.output_base64sha256
  timeout          = var.lambda_timeout

  environment {
    variables = {
      IP_SET_ID   = data.aws_wafv2_ip_set.soar_blocklist.id
      IP_SET_NAME = data.aws_wafv2_ip_set.soar_blocklist.name
      WAF_SCOPE   = "REGIONAL"
    }
  }

  vpc_config {
    subnet_ids         = var.lambda_subnet_ids
    security_group_ids = [var.lambda_security_group_id]
  }
}

# -------- EventBridge Routing --------
resource "aws_cloudwatch_event_rule" "to_rule_engine" {
  name           = "${var.project}-alerts-rule"
  description    = "Route collector alerts to rule engine"
  event_bus_name = aws_cloudwatch_event_bus.soar.name
  event_pattern  = jsonencode({
    "source"      : ["soar.collector"],
    "detail-type" : ["alert"]
  })
}

resource "aws_cloudwatch_event_target" "to_rule_engine" {
  rule           = aws_cloudwatch_event_rule.to_rule_engine.name
  event_bus_name = aws_cloudwatch_event_bus.soar.name
  arn            = aws_lambda_function.rule_engine.arn
}

resource "aws_lambda_permission" "allow_eb_to_rule" {
  statement_id  = "AllowExecutionFromEventBridgeRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.rule_engine.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.to_rule_engine.arn
}

resource "aws_cloudwatch_event_rule" "critical_with_ip" {
  name           = "${var.project}-critical-with-ip"
  event_bus_name = aws_cloudwatch_event_bus.soar.name

  event_pattern = <<JSON
{
  "source": ["soar.collector"],
  "detail-type": ["alert"],
  "detail": {
    "severity": ["critical"],
    "src_ip": [{ "exists": true }]
  }
}
JSON
}

resource "aws_cloudwatch_event_target" "critical_to_blocker" {
  rule           = aws_cloudwatch_event_rule.critical_with_ip.name
  event_bus_name = aws_cloudwatch_event_bus.soar.name
  arn            = aws_lambda_function.blocker.arn
}

resource "aws_lambda_permission" "allow_eb_to_blocker" {
  statement_id  = "AllowExecutionFromEventBridgeBlocker"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.blocker.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.critical_with_ip.arn
}

# -------- Monitoring → SOAR bus --------
resource "aws_cloudwatch_event_rule" "monitoring_to_soar" {
  name           = "${var.project}-monitoring-to-soar"
  description    = "Forward monitoring alerts to SOAR"
  event_bus_name = aws_cloudwatch_event_bus.soar.name
  event_pattern  = jsonencode({
    "source"      : ["aws.cloudwatch","aws.securityhub","aws.guardduty"],
    "detail-type" : ["CloudWatch Alarm State Change","Security Hub Findings - Imported"]
  })
}

resource "aws_cloudwatch_event_target" "monitoring_target" {
  rule           = aws_cloudwatch_event_rule.monitoring_to_soar.name
  event_bus_name = aws_cloudwatch_event_bus.soar.name
  arn            = aws_lambda_function.rule_engine.arn
}

resource "aws_lambda_permission" "allow_eventbridge_monitoring" {
  statement_id  = "AllowExecutionFromEventBridgeMonitoring"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.rule_engine.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.monitoring_to_soar.arn
}

# -------- API Gateway --------
resource "aws_apigatewayv2_api" "collector_api" {
  name          = local.api_name
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "collector_integration" {
  api_id                 = aws_apigatewayv2_api.collector_api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.collector.arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "collector_route" {
  api_id    = aws_apigatewayv2_api.collector_api.id
  route_key = "POST /alerts"
  target    = "integrations/${aws_apigatewayv2_integration.collector_integration.id}"
}

resource "aws_apigatewayv2_stage" "collector_stage" {
  api_id      = aws_apigatewayv2_api.collector_api.id
  name        = local.stage_name
  auto_deploy = true
}

resource "aws_lambda_permission" "allow_apigw_to_invoke_collector" {
  statement_id  = "AllowAPIGWInvokeCollector"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.collector.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.collector_api.execution_arn}/*/*"
}
