output "collector_api_url" {
  description = "POST alerts here"
  value       = aws_apigatewayv2_stage.collector_stage.invoke_url
}

output "event_bus_name" {
  value = aws_cloudwatch_event_bus.soar.name
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "s3_bucket_name" {
  value = aws_s3_bucket.soar_incidents.bucket
}

output "collector_lambda_name" {
  value = aws_lambda_function.collector.function_name
}

output "rule_engine_lambda_name" {
  value = aws_lambda_function.rule_engine.function_name
}

output "blocker_lambda_name" {
  value = aws_lambda_function.blocker.function_name
}
