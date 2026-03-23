# ── Lambda function packaging ─────────────────────────────────────────────────

data "archive_file" "incident_context_writer" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/incident_context_writer/index.py"
  output_path = "${path.module}/.build/incident_context_writer.zip"
}

data "archive_file" "voice_alert_generator" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/voice_alert_generator/index.py"
  output_path = "${path.module}/.build/voice_alert_generator.zip"
}

data "archive_file" "connect_call_trigger" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/connect_call_trigger/index.py"
  output_path = "${path.module}/.build/connect_call_trigger.zip"
}

data "archive_file" "security_ai_assistant" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/security_ai_assistant/index.py"
  output_path = "${path.module}/.build/security_ai_assistant.zip"
}

# ── incident-context-writer ───────────────────────────────────────────────────

resource "aws_lambda_function" "incident_context_writer" {
  function_name    = "${local.prefix}-incident-context-writer"
  role             = aws_iam_role.lambda_exec.arn
  handler          = "index.lambda_handler"
  runtime          = "python3.12"
  timeout          = 30
  memory_size      = 128
  filename         = data.archive_file.incident_context_writer.output_path
  source_code_hash = data.archive_file.incident_context_writer.output_base64sha256

  environment {
    variables = {
      DYNAMODB_TABLE = aws_dynamodb_table.incident_context.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda_context_writer]
  tags       = var.tags
}

# ── voice-alert-generator ─────────────────────────────────────────────────────

resource "aws_lambda_function" "voice_alert_generator" {
  function_name    = "${local.prefix}-voice-alert-generator"
  role             = aws_iam_role.lambda_exec.arn
  handler          = "index.lambda_handler"
  runtime          = "python3.12"
  timeout          = 60
  memory_size      = 256
  filename         = data.archive_file.voice_alert_generator.output_path
  source_code_hash = data.archive_file.voice_alert_generator.output_base64sha256

  environment {
    variables = {
      AUDIO_BUCKET = aws_s3_bucket.audio.bucket
      POLLY_VOICE  = "Joanna"
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda_voice_generator]
  tags       = var.tags
}

# ── connect-call-trigger ──────────────────────────────────────────────────────

resource "aws_lambda_function" "connect_call_trigger" {
  function_name    = "${local.prefix}-connect-call-trigger"
  role             = aws_iam_role.lambda_exec.arn
  handler          = "index.lambda_handler"
  runtime          = "python3.12"
  timeout          = 30
  memory_size      = 128
  filename         = data.archive_file.connect_call_trigger.output_path
  source_code_hash = data.archive_file.connect_call_trigger.output_base64sha256

  environment {
    variables = {
      CONNECT_INSTANCE_ID      = var.connect_instance_id
      CONNECT_CONTACT_FLOW_ID  = var.connect_contact_flow_id
      CONNECT_SOURCE_PHONE     = var.connect_source_phone
      ONCALL_PHONE_NUMBER      = var.oncall_phone_number
      # Connect is not available in ap-south-1 — point to the region where your instance lives
      CONNECT_REGION           = var.connect_region
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda_call_trigger]
  tags       = var.tags
}

# ── security-ai-assistant ─────────────────────────────────────────────────────

resource "aws_lambda_function" "security_ai_assistant" {
  function_name    = "${local.prefix}-security-ai-assistant"
  role             = aws_iam_role.lambda_exec.arn
  handler          = "index.lambda_handler"
  runtime          = "python3.12"
  timeout          = 60
  memory_size      = 256
  filename         = data.archive_file.security_ai_assistant.output_path
  source_code_hash = data.archive_file.security_ai_assistant.output_base64sha256

  environment {
    variables = {
      DYNAMODB_TABLE   = aws_dynamodb_table.incident_context.name
      BEDROCK_MODEL_ID = "anthropic.claude-3-sonnet-20240229-v1:0"
      MAX_TOKENS       = "512"
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda_ai_assistant]
  tags       = var.tags
}

# ── Step Functions state machine ──────────────────────────────────────────────

resource "aws_sfn_state_machine" "escalation" {
  name     = "${local.prefix}-escalation"
  role_arn = aws_iam_role.sfn_exec.arn
  type     = "STANDARD"

  definition = templatefile("${path.module}/../step-functions/state-machine.json", {
    IncidentContextWriterArn = aws_lambda_function.incident_context_writer.arn
    VoiceAlertGeneratorArn   = aws_lambda_function.voice_alert_generator.arn
    ConnectCallTriggerArn    = aws_lambda_function.connect_call_trigger.arn
  })

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.step_functions.arn}:*"
    include_execution_data = true
    level                  = "ALL"
  }

  tags = var.tags
}
