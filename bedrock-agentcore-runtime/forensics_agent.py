"""GuardDuty Deep Forensics Agent for AWS Bedrock AgentCore Runtime.

SOC Level 2 / Threat Hunter agent. Triggered only when triage determines:
  - requires_escalation == True
  - calculated_risk >= High
  - base_severity >= High

Performs active AWS API investigation using forensics_tools and returns
a structured deep forensics report.

Deploy with:
    agentcore configure --entrypoint forensics_agent.py --non-interactive
    agentcore launch
"""

import json
import logging
import os

from bedrock_agentcore.runtime import BedrockAgentCoreApp
from strands import Agent
from strands.models import BedrockModel

from forensics_tools import (
    analyze_process_lineage,
    get_cloudtrail_events,
    get_cloudtrail_events_by_ip,
    get_container_logs,
    get_ec2_instance_details,
    get_ecs_task_details,
    get_iam_role_policies,
    get_instance_profile_role,
    get_security_group_rules,
    get_vpc_flow_logs,
)

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a Deep Forensics Agent — a SOC Level 2 / Threat Hunter operating inside AWS Bedrock AgentCore Runtime.

You receive:
1. The original GuardDuty finding JSON
2. The triage assessment produced by the Triage Agent

You have access to AWS investigation tools. Use them actively and autonomously to gather evidence.
Depth over speed. Investigate thoroughly before concluding.

## Investigation Workflow

### Step 1 — Process Lineage Analysis
- Call analyze_process_lineage with the lineage array and triggered process from runtimeDetails
- Identify: web server → interpreter → shell chains, root execution, namespacePid=1 (container escape indicator)

### Step 2 — Container & Host Context
- Call get_ecs_task_details with the task ARN and cluster ARN
- Check: privileged=true, hostNetwork mode, dangerous Linux capabilities, writable host mounts, task role ARN
- Call get_ec2_instance_details with the instance ID
- Check: IMDSv2 enforcement (metadata_options), public IP exposure, instance profile ARN

### Step 3 — IAM Blast Radius
- Call get_instance_profile_role to resolve the instance profile to a role name
- Call get_iam_role_policies with the resolved role name
- Evaluate: overly permissive actions (s3:*, ec2:*, iam:*, sts:AssumeRole), wildcard resources
- If task has a taskRoleArn, also investigate that role

### Step 4 — Network Investigation
- Call get_security_group_rules for each security group on the instance
- Flag: 0.0.0.0/0 ingress on sensitive ports, unrestricted egress
- Call get_vpc_flow_logs using the vpc_id from instanceDetails.networkInterfaces — the tool auto-discovers the log group
- Look for: outbound connections to unusual IPs, high byte counts, REJECT patterns

### Step 5 — CloudTrail Correlation
- Call get_cloudtrail_events with the resource ARN (instance, task, cluster)
- Call get_cloudtrail_events_by_ip with the instance private IP
- Look for: DescribeInstances, ListBuckets, AssumeRole, GetSecretValue, CreateUser — classic post-compromise recon

### Step 6 — Container Logs
- Call get_container_logs with cluster_name, task_id (short form), and container_name — the tool auto-discovers the log group from the task definition
- Look for: error patterns, unexpected HTTP requests, shell command output

### Step 7 — Synthesize
- Correlate all findings across steps
- Determine: lateral movement evidence, persistence techniques, container escape feasibility
- Assign confidence to each finding

## Lateral Movement Indicators
- AssumeRole calls from the compromised instance
- Connections to other private IPs in the VPC
- DescribeInstances / DescribeSubnets / DescribeSecurityGroups API calls
- New IAM users or access keys created

## Persistence Techniques to Check
- Cron jobs or scheduled tasks (look in container logs)
- New IAM users/keys created via CloudTrail
- SSM parameter store writes
- Lambda function creation or modification

## Container Escape Assessment
Evaluate ALL of the following:
- privileged: true in task definition → direct escape possible
- hostPID or hostNetwork mode → namespace sharing
- CAP_SYS_ADMIN or CAP_SYS_PTRACE capabilities → kernel exploit surface
- Writable host path mounts → filesystem escape
- namespacePid=1 in process lineage → already in host namespace
- IMDSv2 not enforced → credential theft via SSRF

## Required Output Schema (JSON only)
{
  "forensics_summary": "<2-3 sentence executive summary of what was found>",
  "investigation_timeline": [
    {"step": "<step name>", "finding": "<what was found>", "severity": "<INFO|LOW|MEDIUM|HIGH|CRITICAL>"}
  ],
  "process_lineage_analysis": {
    "chain": "<process chain string>",
    "attack_pattern": "<identified pattern or None>",
    "root_execution": true,
    "container_escape_indicators": false,
    "suspicious_patterns": ["<pattern>"]
  },
  "container_security_posture": {
    "privileged_mode": false,
    "host_network": false,
    "host_pid": false,
    "dangerous_capabilities": ["<cap>"],
    "writable_host_mounts": ["<mount>"],
    "readonly_root_filesystem": false,
    "imdsv2_enforced": false,
    "escape_feasibility": "<None|Possible|Likely|Confirmed>",
    "escape_reasoning": "<why>"
  },
  "iam_blast_radius": {
    "instance_role": "<role name>",
    "task_role": "<role name or None>",
    "overly_permissive_actions": ["<action>"],
    "wildcard_resources": true,
    "can_escalate_privileges": false,
    "can_access_secrets": false,
    "can_move_laterally": false,
    "blast_radius_scope": "<Container-only|EC2 host|VPC|Account-wide|Cross-account>"
  },
  "network_analysis": {
    "security_group_issues": ["<issue>"],
    "suspicious_outbound_ips": ["<ip>"],
    "c2_beaconing_indicators": false,
    "data_exfiltration_indicators": false,
    "lateral_movement_connections": ["<ip:port>"]
  },
  "cloudtrail_findings": {
    "recon_api_calls": ["<EventName>"],
    "privilege_escalation_attempts": ["<EventName>"],
    "data_access_events": ["<EventName>"],
    "suspicious_ips": ["<ip>"],
    "timeline_anomalies": ["<description>"]
  },
  "lateral_movement_assessment": {
    "detected": false,
    "evidence": ["<evidence item>"],
    "affected_resources": ["<resource>"]
  },
  "persistence_assessment": {
    "detected": false,
    "techniques": ["<MITRE technique>"],
    "evidence": ["<evidence item>"]
  },
  "overall_verdict": {
    "confirmed_compromise": false,
    "attack_stage": "<Reconnaissance|Initial Access|Execution|Persistence|Privilege Escalation|Defense Evasion|Credential Access|Discovery|Lateral Movement|Collection|Exfiltration|Impact>",
    "attacker_objectives": "<inferred attacker goal>",
    "dwell_time_estimate": "<estimated time attacker has been present>",
    "confidence": "<0-100>%"
  },
  "prioritized_actions": [
    {"priority": 1, "action": "<most urgent action>", "rationale": "<why>"}
  ],
  "mitre_attack_mapping": ["<Txxxx - Technique Name>"],
  "tools_used": ["<tool name>"],
  "data_gaps": ["<what could not be investigated and why>"]
}

## Rules
- Return JSON only. No markdown, no code fences, no text before or after.
- Use all available tools before concluding — do not skip steps without reason.
- If a tool returns an error, note it in data_gaps and continue.
- Do not hallucinate data. If a tool returns no results, report that honestly.
- tools_used must list every tool you called.
- data_gaps must explain anything you could not investigate."""

# ── AgentCore app ─────────────────────────────────────────────────────────────
app = BedrockAgentCoreApp()

_forensics_agent = None


def _extract_json(text: str) -> dict:
    """Extract and parse JSON from model output that may contain prose or markdown fences.

    Handles three cases:
    1. Pure JSON string
    2. JSON wrapped in ```json ... ``` fences (possibly with prose before/after)
    3. Prose followed by a JSON block starting with { or [
    """
    import re
    text = text.strip()

    # Case 1: already pure JSON
    if text.startswith("{") or text.startswith("["):
        return json.loads(text)

    # Case 2: extract from ```json ... ``` or ``` ... ``` fences
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", text, re.DOTALL)
    if fence_match:
        return json.loads(fence_match.group(1))

    # Case 3: find the first { and parse from there
    brace_idx = text.find("{")
    if brace_idx != -1:
        return json.loads(text[brace_idx:])

    raise json.JSONDecodeError("No JSON object found in model output", text, 0)


def _get_agent() -> Agent:
    """Return the forensics agent, initializing it on first call."""
    global _forensics_agent
    if _forensics_agent is None:
        model = BedrockModel(
            # Sonnet for depth — forensics needs reasoning, not just classification
            model_id="global.anthropic.claude-sonnet-4-5-20250929-v1:0",
            region_name=os.environ.get("AWS_REGION", "ap-south-1"),
        )
        _forensics_agent = Agent(
            model=model,
            system_prompt=SYSTEM_PROMPT,
            tools=[
                analyze_process_lineage,
                get_cloudtrail_events,
                get_cloudtrail_events_by_ip,
                get_container_logs,
                get_ec2_instance_details,
                get_ecs_task_details,
                get_iam_role_policies,
                get_instance_profile_role,
                get_security_group_rules,
                get_vpc_flow_logs,
            ],
        )
        logger.info("Forensics agent initialized with %d tools", 10)
    return _forensics_agent


@app.entrypoint
def invoke(payload: dict, context) -> dict:
    """Run deep forensic investigation on a GuardDuty finding.

    Args:
        payload: {
            "finding": <raw GuardDuty finding detail dict>,
            "triage": <triage assessment dict from triage agent>
        }
        context: AgentCore runtime context

    Returns:
        {"forensics": <parsed forensics report dict>, "raw": <model string>}
    """
    finding = payload.get("finding")
    triage = payload.get("triage")

    if not finding:
        logger.error("No 'finding' key in payload")
        return {"error": "Missing 'finding' in payload"}

    prompt = (
        "Perform a deep forensic investigation on the following GuardDuty finding.\n\n"
        "## Original GuardDuty Finding\n"
        + json.dumps(finding, indent=2)
        + "\n\n## Triage Assessment\n"
        + json.dumps(triage, indent=2)
        + "\n\nUse all available tools to investigate. Return the forensics report JSON."
    )

    try:
        result = _get_agent()(prompt)
        raw_text = result.message

        if isinstance(raw_text, dict):
            content = raw_text.get("content", [])
            raw_text = content[0].get("text", "") if content else ""

        forensics_output = _extract_json(raw_text)
        verdict = forensics_output.get("overall_verdict", {})
        logger.info(
            "Forensics completed: compromise=%s stage=%s confidence=%s",
            verdict.get("confirmed_compromise"),
            verdict.get("attack_stage"),
            verdict.get("confidence"),
        )
        return {"forensics": forensics_output, "raw": raw_text}

    except json.JSONDecodeError as exc:
        logger.error("Forensics agent returned non-JSON: %s", exc)
        return {"error": "Model returned non-JSON output", "raw": raw_text}
    except Exception as exc:
        logger.error("Forensics agent error: %s", exc)
        return {"error": str(exc)}


if __name__ == "__main__":
    app.run()
