#!/usr/bin/env bash
# deploy.sh — Deploy the AI Voice SOC Escalation System
# Usage: ./deploy.sh [--region ap-south-1] [--profile default]
set -euo pipefail

REGION="${AWS_REGION:-ap-south-1}"
PROFILE="${AWS_PROFILE:-default}"

while [[ $# -gt 0 ]]; do
  case $1 in
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

echo "=== AI Voice SOC Escalation — Deployment ==="
echo "Region : $REGION"
echo "Profile: $PROFILE"
echo ""

# ── Step 1: Validate prerequisites ───────────────────────────────────────────
command -v terraform >/dev/null 2>&1 || { echo "ERROR: terraform not found"; exit 1; }
command -v aws >/dev/null 2>&1       || { echo "ERROR: aws CLI not found"; exit 1; }

# ── Step 2: Terraform deploy ──────────────────────────────────────────────────
echo "[1/4] Deploying infrastructure with Terraform..."
cd "$(dirname "$0")/infrastructure"

terraform init -upgrade
terraform plan -out=tfplan
terraform apply tfplan

STATE_MACHINE_ARN=$(terraform output -raw state_machine_arn)
echo "State Machine ARN: $STATE_MACHINE_ARN"

# ── Step 3: Update existing GuardDuty Lambda env var ─────────────────────────
echo ""
echo "[2/4] Updating existing GuardDuty Lambda with ESCALATION_STATE_MACHINE_ARN..."

# Detect the Lambda function name from the existing CloudFormation stack
STACK_NAME="${STACK_NAME:-guardduty-notifications}"
LAMBDA_NAME=$(aws cloudformation describe-stack-resources \
  --stack-name "$STACK_NAME" \
  --query "StackResources[?ResourceType=='AWS::Lambda::Function'].PhysicalResourceId" \
  --output text \
  --region "$REGION" \
  --profile "$PROFILE" 2>/dev/null || echo "")

if [[ -z "$LAMBDA_NAME" ]]; then
  echo "WARNING: Could not auto-detect Lambda name from stack '$STACK_NAME'."
  echo "Manually run:"
  echo "  aws lambda update-function-configuration \\"
  echo "    --function-name <YOUR_LAMBDA_NAME> \\"
  echo "    --environment 'Variables={ESCALATION_STATE_MACHINE_ARN=$STATE_MACHINE_ARN}' \\"
  echo "    --region $REGION"
else
  # Merge new env var into existing configuration
  EXISTING_ENV=$(aws lambda get-function-configuration \
    --function-name "$LAMBDA_NAME" \
    --query "Environment.Variables" \
    --output json \
    --region "$REGION" \
    --profile "$PROFILE")

  UPDATED_ENV=$(echo "$EXISTING_ENV" | python3 -c "
import json, sys
env = json.load(sys.stdin)
env['ESCALATION_STATE_MACHINE_ARN'] = '$STATE_MACHINE_ARN'
print(json.dumps({'Variables': env}))
")

  aws lambda update-function-configuration \
    --function-name "$LAMBDA_NAME" \
    --environment "$UPDATED_ENV" \
    --region "$REGION" \
    --profile "$PROFILE"
  echo "Lambda updated: $LAMBDA_NAME"
fi

# ── Step 4: Create Lex bot ────────────────────────────────────────────────────
echo ""
echo "[3/4] Creating Amazon Lex SecuritySOCBot..."
LEX_ROLE_ARN=$(cd "$(dirname "$0")/infrastructure" && terraform output -raw lex_bot_role_arn)

BOT_DEF=$(cat "$(dirname "$0")/lex/bot-definition.json" | \
  sed "s|\${LexBotRoleArn}|$LEX_ROLE_ARN|g")

BOT_ID=$(aws lexv2-models create-bot \
  --bot-name "SecuritySOCBot" \
  --description "AI Security Assistant for GuardDuty voice escalation" \
  --role-arn "$LEX_ROLE_ARN" \
  --data-privacy '{"childDirected": false}' \
  --idle-session-ttl-in-seconds 300 \
  --region "$REGION" \
  --profile "$PROFILE" \
  --query "botId" --output text 2>/dev/null || \
  aws lexv2-models list-bots \
    --filters '[{"name":"BotName","values":["SecuritySOCBot"],"operator":"EQ"}]' \
    --region "$REGION" --profile "$PROFILE" \
    --query "botSummaries[0].botId" --output text)

echo "Lex Bot ID: $BOT_ID"
echo ""
echo "NOTE: Complete Lex bot locale, intents, and alias setup via AWS Console"
echo "      or use the lex/bot-definition.json as reference."

# ── Step 5: Connect contact flow ──────────────────────────────────────────────
echo ""
echo "[4/4] Amazon Connect contact flow..."
echo "Import voice-escalation/connect/contact-flow.json into your Connect instance:"
echo "  Console → Amazon Connect → Your Instance → Contact flows → Import"
echo "  Then update CONNECT_CONTACT_FLOW_ID in terraform.tfvars"

echo ""
echo "=== Deployment complete ==="
echo "State Machine ARN: $STATE_MACHINE_ARN"
echo ""
echo "Next steps:"
echo "  1. Import the Connect contact flow and note the flow ID"
echo "  2. Update terraform.tfvars with connect_contact_flow_id"
echo "  3. Run 'terraform apply' again to update the Lambda env var"
echo "  4. Complete Lex bot setup in the console and link to security-ai-assistant Lambda"
