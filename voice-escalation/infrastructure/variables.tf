variable "aws_region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "ap-south-1"
}

variable "connect_instance_id" {
  description = "Amazon Connect instance ID (not ARN)"
  type        = string
}

variable "connect_region" {
  description = <<-EOT
    AWS region where your Amazon Connect instance lives.
    Connect is NOT available in ap-south-1 (Mumbai) — use us-east-1 (N. Virginia)
    or another supported region. See: https://docs.aws.amazon.com/connect/latest/adminguide/regions.html
  EOT
  type        = string
  default     = "us-east-1"
}

variable "connect_contact_flow_id" {
  description = "Amazon Connect contact flow ID for the SOC escalation flow"
  type        = string
}

variable "connect_source_phone" {
  description = "Claimed phone number in Amazon Connect to use as caller ID (E.164)"
  type        = string
}

variable "oncall_phone_number" {
  description = "On-call engineer phone number to call (E.164, e.g. +919876543210)"
  type        = string
  sensitive   = true
}

variable "existing_guardduty_lambda_role_name" {
  description = "IAM role name of the existing GuardDuty Lambda function (to grant Step Functions start permission)"
  type        = string
}

variable "tags" {
  description = "Resource tags"
  type        = map(string)
  default = {
    Project   = "GuardDuty-Voice-SOC"
    ManagedBy = "Terraform"
  }
}
