variable "project" {
  description = "Project name prefix for all resources"
  type        = string
  default     = "soar"
}

variable "region" {
  description = "AWS region"
  type        = string
  default     = "eu-central-1"
}

variable "alert_email" {
  description = "Email to subscribe for critical alerts (SNS). Terraform will prompt you."
  type        = string

  validation {
    condition     = can(regex("^\\S+@\\S+\\.\\S+$", var.alert_email))
    error_message = "Enter a valid single email like name@example.com (no quotes/spaces)."
  }
}


variable "target_sg_id" {
  description = "Security Group ID to modify when blocking a malicious IP"
  type        = string
  default     = "" # e.g., sg-0123456789abcdef0
}

variable "lambda_timeout" {
  description = "Timeout for Lambdas in seconds"
  type        = number
  default     = 10
}
variable "lambda_subnet_ids" {
  description = "Private subnet IDs where SOAR Lambdas run"
  type        = list(string)
}

variable "lambda_security_group_id" {
  description = "Security group ID for SOAR Lambdas"
  type        = string
}
