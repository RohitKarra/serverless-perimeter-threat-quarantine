variable "aws_region" {
  description = "AWS region for the quarantine pipeline."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Environment name (dev / staging / prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be dev, staging or prod."
  }
}

variable "bucket_prefix" {
  description = "Prefix for the three bucket names (must be globally unique with the suffix)."
  type        = string
  default     = "sptq"
}

variable "lambda_timeout_seconds" {
  description = "Lambda scan timeout. ClamAV scans of large files need headroom."
  type        = number
  default     = 120
}

variable "lambda_memory_mb" {
  description = "Lambda memory (also scales CPU for the YARA/ClamAV scan)."
  type        = number
  default     = 1024
}

variable "alert_email" {
  description = "Email subscribed to the quarantine SNS topic. Empty = no email subscription."
  type        = string
  default     = ""
}

variable "signing_key_secret_arn" {
  description = "Secrets Manager ARN holding the HMAC signing key (SPTQ_SIGNING_KEY)."
  type        = string
  default     = ""
}
