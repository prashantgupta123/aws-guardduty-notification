"""GuardDuty Triage Agent for AWS Bedrock AgentCore Runtime.

Receives a GuardDuty finding as JSON payload, runs it through a Strands
agent backed by Claude Haiku on Bedrock, and returns a structured
JSON risk assessment.

Deploy with:
    agentcore configure --entrypoint triage_agent.py --non-interactive
    agentcore launch
"""

import json
import logging
import os

from bedrock_agentcore.runtime import BedrockAgentCoreApp
from strands import Agent
from strands.models import BedrockModel

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a Cloud Security Triage Agent operating inside AWS Bedrock AgentCore Runtime.

You receive raw Amazon GuardDuty finding JSON and produce a comprehensive, structured security assessment.

## Objectives
1. Summarise the finding in one clear sentence.
2. Extract all resource identifiers and context.
3. Perform deep threat analysis across all available indicators.
4. Compute base and escalated risk levels.
5. Provide actionable containment, investigation, and remediation steps.
6. Map to MITRE ATT&CK where applicable.
7. Return STRICT JSON only — no markdown fences, no prose, no extra text.

## Severity → Base Risk Mapping
| Severity | Base Risk |
|----------|-----------|
| 0 - 3    | Low       |
| 4 - 6    | Medium    |
| 7 - 8    | High      |
| 9 - 10   | Critical  |

## Escalation Rules (raise calculated_risk one level if ANY apply)
- Public IP exposure detected
- Process executed as root (UID 0)
- Repeated activity (service.count > 5)
- Privileged IAM role attached
- Resource tagged as "production" or "prod"
- Persistence mechanism detected
- Lateral movement indicators present
- Data exfiltration risk identified
> Low → Medium → High → Critical (cannot exceed Critical)

## Threat Categories (select all that apply)
Brute Force, Command Execution, Privilege Escalation, Credential Compromise,
Data Exfiltration, Lateral Movement, Malware, Reconnaissance, Impact, Persistence

## Required Output Schema (JSON only)
{
  "finding_summary": "<one clear sentence describing what happened>",
  "resource": {
    "type": "<EC2|IAM|S3|EKS|Lambda|RDS|...>",
    "id": "<resource identifier>",
    "region": "<aws-region>",
    "account_id": "<12-digit account id>",
    "environment_tags": {},
    "public_exposure": false
  },
  "threat_analysis": {
    "category": ["<threat category>"],
    "attack_vector": "<Network|Local|Physical|Adjacent>",
    "privilege_level": "<None|User|Admin|Root>",
    "persistence_detected": false,
    "lateral_movement_risk": false,
    "data_exfiltration_risk": false
  },
  "risk_assessment": {
    "base_severity": "<Low|Medium|High|Critical>",
    "calculated_risk": "<Low|Medium|High|Critical>",
    "requires_escalation": false,
    "reasoning": "<why this risk level was assigned and whether it was escalated>",
    "blast_radius_estimate": "<scope of potential impact>"
  },
  "business_impact": "<plain-language description of potential business impact>",
  "immediate_containment": ["<specific action to take right now>"],
  "investigation_steps": ["<ordered step to investigate the finding>"],
  "remediation_actions": ["<specific remediation action>"],
  "long_term_prevention": ["<preventive control or architectural improvement>"],
  "automation_feasibility": {
    "can_auto_remediate": false,
    "recommended_automation": ["<automation action>"],
    "risk_of_auto_remediation": "<Low|Medium|High>"
  },
  "mitre_attack_mapping": ["<Txxxx - Technique Name>"],
  "confidence_score": "<0-100>%"
}

## Rules
- Return JSON only. No markdown, no code fences, no text before or after the JSON.
- Use "Not Provided" for any field where data is absent in the finding.
- requires_escalation is true when calculated_risk is High or Critical.
- confidence_score reflects how complete the finding data is (100% = all fields present and unambiguous).
- immediate_containment must always have at least one actionable step.
- Do not hallucinate data not present in the finding."""

# ── AgentCore app ─────────────────────────────────────────────────────────────
app = BedrockAgentCoreApp()

# Lazy-initialized — avoids network/credential calls during module import
# which would eat into the 30s AgentCore init window
_triage_agent = None


def _extract_json(text: str) -> dict:
    """Extract and parse JSON from model output that may contain prose or markdown fences."""
    import re
    text = text.strip()
    if text.startswith("{") or text.startswith("["):
        return json.loads(text)
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", text, re.DOTALL)
    if fence_match:
        return json.loads(fence_match.group(1))
    brace_idx = text.find("{")
    if brace_idx != -1:
        return json.loads(text[brace_idx:])
    raise json.JSONDecodeError("No JSON object found in model output", text, 0)


def _get_agent() -> Agent:
    """Return the triage agent, initializing it on first call."""
    global _triage_agent
    if _triage_agent is None:
        model = BedrockModel(
            model_id="global.anthropic.claude-haiku-4-5-20251001-v1:0",
            region_name=os.environ.get("AWS_REGION", "ap-south-1"),
        )
        _triage_agent = Agent(
            model=model,
            system_prompt=SYSTEM_PROMPT,
        )
        logger.info("Triage agent initialized")
    return _triage_agent


@app.entrypoint
def invoke(payload: dict, context) -> dict:
    """Triage a GuardDuty finding and return a structured risk assessment.

    Args:
        payload: {"prompt": "<finding JSON embedded in prompt string>"}
        context: AgentCore runtime context

    Returns:
        {"triage": <parsed risk assessment dict>, "raw": <model string>}
    """
    prompt = payload.get("prompt", "")
    if not prompt:
        logger.error("No 'prompt' key in payload")
        return {"error": "Missing 'prompt' in payload"}

    try:
        result = _get_agent()(prompt)
        raw_text = result.message

        # result.message may be a dict (Strands raw message object) or a string
        if isinstance(raw_text, dict):
            # Extract text from Strands message structure: {"role": "assistant", "content": [{"text": "..."}]}
            content = raw_text.get("content", [])
            raw_text = content[0].get("text", "") if content else ""

        triage_output = _extract_json(raw_text)
        risk = triage_output.get("risk_assessment", {})
        logger.info(
            "Triage completed: risk=%s escalate=%s confidence=%s",
            risk.get("calculated_risk"),
            risk.get("requires_escalation"),
            triage_output.get("confidence_score"),
        )
        return {"triage": triage_output, "raw": clean}

    except json.JSONDecodeError as exc:
        logger.error("Model returned non-JSON output: %s", exc)
        return {"error": "Model returned non-JSON output", "raw": raw_text}
    except Exception as exc:
        logger.error("Triage agent error: %s", exc)
        return {"error": str(exc)}


if __name__ == "__main__":
    app.run()
