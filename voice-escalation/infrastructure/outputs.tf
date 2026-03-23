output "state_machine_arn" {
  description = "ARN of the escalation Step Functions state machine"
  value       = aws_sfn_state_machine.escalation.arn
}

output "audio_bucket_name" {
  description = "S3 bucket name for Polly audio files"
  value       = aws_s3_bucket.audio.bucket
}

output "dynamodb_table_name" {
  description = "DynamoDB table for incident context"
  value       = aws_dynamodb_table.incident_context.name
}

output "lambda_arns" {
  description = "ARNs of all deployed Lambda functions"
  value = {
    incident_context_writer = aws_lambda_function.incident_context_writer.arn
    voice_alert_generator   = aws_lambda_function.voice_alert_generator.arn
    connect_call_trigger    = aws_lambda_function.connect_call_trigger.arn
    security_ai_assistant   = aws_lambda_function.security_ai_assistant.arn
  }
}

output "lex_bot_role_arn" {
  description = "IAM role ARN to use when creating the Lex bot"
  value       = aws_iam_role.lex_bot.arn
}
