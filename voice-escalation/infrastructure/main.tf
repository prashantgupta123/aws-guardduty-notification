terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

locals {
  prefix = "guardduty-voice-soc"
}

# ── S3 bucket for Polly audio files ──────────────────────────────────────────

resource "aws_s3_bucket" "audio" {
  bucket        = "${local.prefix}-audio-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
  tags          = var.tags
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audio" {
  bucket = aws_s3_bucket.audio.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audio" {
  bucket                  = aws_s3_bucket.audio.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "audio" {
  bucket = aws_s3_bucket.audio.id
  rule {
    id     = "expire-audio-files"
    status = "Enabled"
    expiration { days = 30 }
  }
}

# ── DynamoDB table for incident context ──────────────────────────────────────

resource "aws_dynamodb_table" "incident_context" {
  name           = "SecurityIncidentContext"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "incident_id"

  attribute {
    name = "incident_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery { enabled = true }

  tags = var.tags
}

# ── CloudWatch Log Groups ─────────────────────────────────────────────────────

resource "aws_cloudwatch_log_group" "step_functions" {
  name              = "/aws/states/${local.prefix}-escalation"
  retention_in_days = 30
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "lambda_context_writer" {
  name              = "/aws/lambda/${local.prefix}-incident-context-writer"
  retention_in_days = 14
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "lambda_voice_generator" {
  name              = "/aws/lambda/${local.prefix}-voice-alert-generator"
  retention_in_days = 14
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "lambda_call_trigger" {
  name              = "/aws/lambda/${local.prefix}-connect-call-trigger"
  retention_in_days = 14
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "lambda_ai_assistant" {
  name              = "/aws/lambda/${local.prefix}-security-ai-assistant"
  retention_in_days = 14
  tags              = var.tags
}

# ── IAM: Lambda execution role ────────────────────────────────────────────────

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

resource "aws_iam_role" "lambda_exec" {
  name = "${local.prefix}-lambda-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "lambda_exec" {
  name = "${local.prefix}-lambda-policy"
  role = aws_iam_role.lambda_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "Logs"
        Effect = "Allow"
        Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Sid    = "DynamoDB"
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.incident_context.arn
      },
      {
        Sid    = "Polly"
        Effect = "Allow"
        Action = ["polly:SynthesizeSpeech"]
        Resource = "*"
      },
      {
        Sid    = "S3Audio"
        Effect = "Allow"
        Action = ["s3:PutObject", "s3:GetObject"]
        Resource = "${aws_s3_bucket.audio.arn}/*"
      },
      {
        Sid    = "Connect"
        Effect = "Allow"
        Action = ["connect:StartOutboundVoiceContact"]
        # Connect instance lives in var.connect_region (not ap-south-1)
        Resource = "arn:aws:connect:${var.connect_region}:${data.aws_caller_identity.current.account_id}:instance/${var.connect_instance_id}/contact/*"
      },
      {
        Sid    = "Bedrock"
        Effect = "Allow"
        Action = ["bedrock:InvokeModel"]
        Resource = "arn:aws:bedrock:${var.aws_region}::foundation-model/anthropic.claude-3-sonnet-20240229-v1:0"
      }
    ]
  })
}

# ── IAM: Step Functions execution role ───────────────────────────────────────

resource "aws_iam_role" "sfn_exec" {
  name = "${local.prefix}-sfn-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "states.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "sfn_exec" {
  name = "${local.prefix}-sfn-policy"
  role = aws_iam_role.sfn_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "InvokeLambdas"
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.incident_context_writer.arn,
          aws_lambda_function.voice_alert_generator.arn,
          aws_lambda_function.connect_call_trigger.arn,
        ]
      },
      {
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = ["logs:CreateLogDelivery", "logs:PutLogEvents", "logs:GetLogDelivery",
                  "logs:UpdateLogDelivery", "logs:DeleteLogDelivery", "logs:ListLogDeliveries",
                  "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DescribeLogGroups"]
        Resource = "*"
      }
    ]
  })
}

# ── IAM: Lex bot role ─────────────────────────────────────────────────────────

resource "aws_iam_role" "lex_bot" {
  name = "${local.prefix}-lex-bot"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lexv2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "lex_bot" {
  name = "${local.prefix}-lex-policy"
  role = aws_iam_role.lex_bot.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["polly:SynthesizeSpeech"]
      Resource = "*"
    }]
  })
}

# ── Lambda permission for Lex to invoke security-ai-assistant ─────────────────

resource "aws_lambda_permission" "lex_invoke_assistant" {
  statement_id  = "AllowLexInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security_ai_assistant.function_name
  principal     = "lexv2.amazonaws.com"
}

# ── Lambda permission for existing GuardDuty Lambda to start Step Functions ──

resource "aws_iam_role_policy" "guardduty_lambda_sfn" {
  name = "${local.prefix}-guardduty-sfn-start"
  # Attach to the existing GuardDuty Lambda role (passed as variable)
  role = var.existing_guardduty_lambda_role_name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "StartEscalationSFN"
      Effect   = "Allow"
      Action   = ["states:StartExecution"]
      Resource = aws_sfn_state_machine.escalation.arn
    }]
  })
}
