#!/bin/bash
# Usage:
#   ./agent-deploy.sh                                          # uses default AWS profile
#   ./agent-deploy.sh --profile my-profile                    # named AWS profile
#   ./agent-deploy.sh --profile my-profile --region us-east-1

set -e

# ── Configuration ─────────────────────────────────────────────────────────────
AGENT_NAME="guardduty_triage_agent"
PYTHON_RUNTIME="PYTHON_3_13"
IDLE_TIMEOUT=300          # 5 min — stateless triage agent, no need to keep warm longer

# IAM role ARN for the agent execution (must have bedrock:InvokeModel + logs permissions)
# Leave empty to let AgentCore auto-create one (fine for dev, set explicitly for prod)
EXECUTION_ROLE_ARN=""

# ── Argument parsing ──────────────────────────────────────────────────────────
AWS_PROFILE_NAME=""
AWS_REGION_NAME=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)        AWS_PROFILE_NAME="$2"; shift 2 ;;
    --region)         AWS_REGION_NAME="$2";  shift 2 ;;
    --execution-role) EXECUTION_ROLE_ARN="$2"; shift 2 ;;
    *) echo "Unknown argument: $1"; exit 1 ;;
  esac
done

# ── AWS credentials ───────────────────────────────────────────────────────────
if [[ -n "$AWS_PROFILE_NAME" ]]; then
  export AWS_PROFILE="$AWS_PROFILE_NAME"
  echo "Using AWS profile: $AWS_PROFILE"
fi

REGION="${AWS_REGION_NAME:-${AWS_DEFAULT_REGION:-us-east-1}}"
export AWS_DEFAULT_REGION="$REGION"
echo "Using region: $REGION"

# ── Install CLI ───────────────────────────────────────────────────────────────
cd bedrock-agentcore-runtime

pip3 install --quiet --upgrade pip
pip3 install --quiet bedrock-agentcore-starter-toolkit

# ── Build configure command ───────────────────────────────────────────────────
CONFIGURE_CMD=(
  agentcore configure
  --entrypoint   triage_agent.py
  --name         "$AGENT_NAME"
  --runtime      "$PYTHON_RUNTIME"
  --idle-timeout "$IDLE_TIMEOUT"
  --region       "$REGION"
  --disable-memory              # stateless triage — no session memory needed
  --non-interactive
)

# Attach execution role if provided
if [[ -n "$EXECUTION_ROLE_ARN" ]]; then
  CONFIGURE_CMD+=(--execution-role "$EXECUTION_ROLE_ARN")
  echo "Using execution role: $EXECUTION_ROLE_ARN"
else
  echo "No execution role specified — AgentCore will auto-create one"
fi

echo "Configuring agent: $AGENT_NAME"
"${CONFIGURE_CMD[@]}"

# ── Deploy ────────────────────────────────────────────────────────────────────
echo "Launching agent to AgentCore Runtime..."
agentcore launch

echo ""
echo "Deploy complete. Run 'agentcore status --agent $AGENT_NAME' to check."
