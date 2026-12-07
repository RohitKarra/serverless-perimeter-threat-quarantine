output "staging_bucket" {
  description = "Public-ingress staging bucket (uploads land here first)."
  value       = aws_s3_bucket.staging.id
}

output "quarantine_bucket" {
  description = "Isolated quarantine bucket (deny-all except analyst role)."
  value       = aws_s3_bucket.quarantine.id
}

output "clean_bucket" {
  description = "Internal bucket receiving only signed, scanned files."
  value       = aws_s3_bucket.clean.id
}

output "scan_queue_url" {
  description = "SQS queue carrying scan jobs from S3 events."
  value       = aws_sqs_queue.scan_jobs.url
}

output "alert_topic_arn" {
  description = "SNS topic for structured quarantine alerts."
  value       = aws_sns_topic.quarantine_alerts.arn
}

output "lambda_function_name" {
  description = "Scanner Lambda function name."
  value       = aws_lambda_function.scanner.function_name
}
