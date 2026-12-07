variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment name."
  type        = string

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "project_name" {
  description = "Short project identifier used in resource names."
  type        = string
  default     = "csr-platform"
}

variable "dry_run" {
  description = "When true, containment is planned and recorded but never executed. Keep true until validated."
  type        = bool
  default     = true
}

variable "auto_contain_min_severity" {
  description = "Minimum severity label that triggers the containment step."
  type        = string
  default     = "HIGH"

  validation {
    condition     = contains(["MEDIUM", "HIGH", "CRITICAL"], var.auto_contain_min_severity)
    error_message = "auto_contain_min_severity must be MEDIUM, HIGH or CRITICAL."
  }
}

variable "protected_principals" {
  description = "IAM user or role names that containment must never touch (break-glass, CI break-glass, and so on)."
  type        = list(string)
  default     = []
}

variable "protected_tag_key" {
  description = "IAM tag key. Principals tagged with this key set to \"true\" are denied to the containment role."
  type        = string
  default     = "csr-protected"
}

variable "account_criticality" {
  description = "Map of AWS account ID to criticality: low, medium, high or critical. Drives customer impact scoring."
  type        = map(string)
  default     = {}
}

variable "default_criticality" {
  description = "Criticality assumed for accounts not listed in account_criticality."
  type        = string
  default     = "medium"

  validation {
    condition     = contains(["low", "medium", "high", "critical"], var.default_criticality)
    error_message = "default_criticality must be low, medium, high or critical."
  }
}

variable "lookback_hours" {
  description = "How far back the investigation step searches CloudTrail for the principal."
  type        = number
  default     = 24
}

variable "raw_evidence_retention_days" {
  description = "Days to retain raw evidence objects in S3 before expiry."
  type        = number
  default     = 365
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for Lambda and Step Functions."
  type        = number
  default     = 90
}

variable "lambda_memory_mb" {
  description = "Memory size for all platform Lambda functions."
  type        = number
  default     = 256
}

variable "alert_email" {
  description = "Optional email address subscribed to the alerts topic. Leave empty to skip."
  type        = string
  default     = ""
}

variable "protect_data" {
  description = "Enable deletion protection on the findings table and retain evidence on destroy."
  type        = bool
  default     = true
}

variable "permissions_boundary_arn" {
  description = "Optional permissions boundary ARN applied to every platform IAM role."
  type        = string
  default     = null
}
