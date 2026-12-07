# S3 buckets -----------------------------------------------------------------
# staging:   public ingress edge -- uploads land here first, never trusted.
# quarantine: isolated zone -- deny-all by default, analyst role only.
# clean:     internal bucket -- only signed, scanned files ever arrive.

locals {
  staging_bucket    = "${var.bucket_prefix}-${var.environment}-staging"
  quarantine_bucket = "${var.bucket_prefix}-${var.environment}-quarantine"
  clean_bucket      = "${var.bucket_prefix}-${var.environment}-clean-internal"
}

resource "aws_kms_key" "buckets" {
  description             = "SPTQ bucket encryption key (${var.environment})"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_s3_bucket" "staging" {
  bucket = local.staging_bucket
}

resource "aws_s3_bucket" "quarantine" {
  bucket = local.quarantine_bucket
}

resource "aws_s3_bucket" "clean" {
  bucket = local.clean_bucket
}

# Public access is blocked on ALL three buckets. "Public staging" means
# "reachable from the public ingress edge via presigned upload URLs",
# never a public ACL / public bucket policy.
resource "aws_s3_bucket_public_access_block" "all" {
  for_each = {
    staging    = aws_s3_bucket.staging.id
    quarantine = aws_s3_bucket.quarantine.id
    clean      = aws_s3_bucket.clean.id
  }
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "all" {
  for_each = {
    staging    = aws_s3_bucket.staging.id
    quarantine = aws_s3_bucket.quarantine.id
    clean      = aws_s3_bucket.clean.id
  }
  bucket = each.value
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "all" {
  for_each = {
    staging    = aws_s3_bucket.staging.id
    quarantine = aws_s3_bucket.quarantine.id
    clean      = aws_s3_bucket.clean.id
  }
  bucket = each.value
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.buckets.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

# Quarantine bucket: deny everyone except the security-analyst role
# (passed in via the bucket policy condition on the account root is a
# placeholder -- tighten `aws:PrincipalArn` to the analyst role ARN).
resource "aws_s3_bucket_policy" "quarantine" {
  bucket = aws_s3_bucket.quarantine.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyAllExceptAnalystRole"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.quarantine.arn,
          "${aws_s3_bucket.quarantine.arn}/*",
        ]
        Condition = {
          StringNotLike = {
            "aws:PrincipalArn" = [
              "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/sptq-security-analyst",
              aws_iam_role.lambda.arn,
            ]
          }
        }
      },
    ]
  })
}

# Staging lifecycle: un-scanned leftovers expire after 7 days so the
# edge bucket can never become a dead-drop.
resource "aws_s3_bucket_lifecycle_configuration" "staging" {
  bucket = aws_s3_bucket.staging.id
  rule {
    id     = "expire-unscanned"
    status = "Enabled"
    filter {}
    expiration { days = 7 }
  }
}

# SQS + SNS ------------------------------------------------------------------

resource "aws_sqs_queue" "scan_jobs" {
  name                       = "${var.bucket_prefix}-${var.environment}-scan-jobs"
  visibility_timeout_seconds = var.lambda_timeout_seconds * 2
  message_retention_seconds  = 1209600 # 14 days

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.scan_jobs_dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_sqs_queue" "scan_jobs_dlq" {
  name = "${var.bucket_prefix}-${var.environment}-scan-jobs-dlq"
}

resource "aws_sqs_queue_policy" "scan_jobs" {
  queue_url = aws_sqs_queue.scan_jobs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "s3.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.scan_jobs.arn
      Condition = {
        ArnEquals = { "aws:SourceArn" = aws_s3_bucket.staging.arn }
      }
    }]
  })
}

resource "aws_s3_bucket_notification" "staging" {
  bucket = aws_s3_bucket.staging.id
  queue {
    queue_arn     = aws_sqs_queue.scan_jobs.arn
    events        = ["s3:ObjectCreated:*"]
    filter_suffix = ""
  }
  depends_on = [aws_sqs_queue_policy.scan_jobs]
}

resource "aws_sns_topic" "quarantine_alerts" {
  name = "${var.bucket_prefix}-${var.environment}-quarantine-alerts"
}

resource "aws_sns_topic_subscription" "alert_email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.quarantine_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Lambda ---------------------------------------------------------------------

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/lambda.zip"
  excludes    = ["__pycache__"]
}

resource "aws_iam_role" "lambda" {
  name = "${var.bucket_prefix}-${var.environment}-scanner"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "lambda" {
  name = "${var.bucket_prefix}-${var.environment}-scanner"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadStaging"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:GetObjectTagging"]
        Resource = [
          "${aws_s3_bucket.staging.arn}/*",
        ]
      },
      {
        Sid    = "WriteCleanAndQuarantine"
        Effect = "Allow"
        Action = [
          "s3:PutObject", "s3:PutObjectTagging", "s3:DeleteObject",
        ]
        Resource = [
          "${aws_s3_bucket.clean.arn}/*",
          "${aws_s3_bucket.quarantine.arn}/*",
          "${aws_s3_bucket.staging.arn}/*",
        ]
      },
      {
        Sid      = "PublishAlerts"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = [aws_sns_topic.quarantine_alerts.arn]
      },
      {
        Sid    = "ConsumeQueue"
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
        ]
        Resource = [aws_sqs_queue.scan_jobs.arn]
      },
      {
        Sid      = "DecryptWithBucketKey"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = [aws_kms_key.buckets.arn]
      },
      {
        Sid    = "Logs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
        ]
        Resource = [
          "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:*",
        ]
      },
    ]
  })
}

resource "aws_lambda_function" "scanner" {
  function_name    = "${var.bucket_prefix}-${var.environment}-scanner"
  role             = aws_iam_role.lambda.arn
  handler          = "lambda_handler.lambda_handler"
  runtime          = "python3.12"
  timeout          = var.lambda_timeout_seconds
  memory_size      = var.lambda_memory_mb
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256

  environment {
    variables = {
      SPTQ_STAGING_BUCKET    = aws_s3_bucket.staging.id
      SPTQ_CLEAN_BUCKET      = aws_s3_bucket.clean.id
      SPTQ_QUARANTINE_BUCKET = aws_s3_bucket.quarantine.id
      SPTQ_ALERT_TOPIC_ARN   = aws_sns_topic.quarantine_alerts.arn
    }
  }
}

resource "aws_lambda_event_source_mapping" "scan_jobs" {
  event_source_arn = aws_sqs_queue.scan_jobs.arn
  function_name    = aws_lambda_function.scanner.arn
  batch_size       = 10
}
