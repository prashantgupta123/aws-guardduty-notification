"""Test script to invoke the GuardDuty Deep Forensics agent on AgentCore Runtime.

Usage:
    python test_forensics_invoke.py --profile default --region ap-south-1
    python test_forensics_invoke.py --profile finops  --region ap-south-1 --agent-arn <arn>

The script uses the real ECS finding from examples/guardduty-event-example.json
and a pre-built triage result that satisfies the escalation trigger conditions:
  requires_escalation=True, calculated_risk>=High, base_severity>=High
"""

import argparse
import json
import uuid

import boto3
from botocore.config import Config

# ── Update this once you deploy the forensics agent ───────────────────────────
AGENT_ARN = "arn:aws:bedrock-agentcore:ap-south-1:123456789123:runtime/guardduty_forensics_agent-XXXXXXXXXX"

# Real ECS finding detail (mirrors examples/guardduty-event-example.json)
SAMPLE_FINDING = {
    "accountId": "123456789123",
    "arn": "arn:aws:guardduty:ap-south-1:123456789123:detector/4acd9ab9425092c302b054cebff16875/finding/94ce4bcc9ee7bdf33cb0963e2043127b",
    "createdAt": "2026-02-26T01:38:48.399Z",
    "id": "94ce4bcc9ee7bdf33cb0963e2043127b",
    "region": "ap-south-1",
    "severity": 8.0,
    "type": "Execution:Runtime/SuspiciousCommand",
    "title": "A resource of type ECSCluster has executed a suspicious command.",
    "description": "Process sh in ECSCluster has executed the suspicious command sh -c \"uname <options>\".",
    "resource": {
        "resourceType": "ECSCluster",
        "ecsClusterDetails": {
            "arn": "arn:aws:ecs:ap-south-1:123456789123:cluster/non-prod-example-kong",
            "name": "non-prod-example-kong",
            "status": "ACTIVE",
            "taskDetails": {
                "arn": "arn:aws:ecs:ap-south-1:123456789123:task/non-prod-example-kong/1dffc1bac9564c98b3b8b02b9412b939",
                "definitionArn": "arn:aws:ecs:ap-south-1:123456789123:task-definition/non-prod-example-kong-manager",
                "launchType": "EC2",
                "containers": [
                    {
                        "name": "kong-manager",
                        "image": "123456789123.dkr.ecr.ap-south-1.amazonaws.com/non-prod-example-kong:non-prod_latest",
                        "containerRuntime": "docker",
                        "id": "31e65bc89e11ffd4ae00afe1396ce4f240580d64f6cfc9f01b07d4ef8c2a7933",
                    }
                ],
            },
        },
        "instanceDetails": {
            "instanceId": "i-09fcc81849fbf30d5",
            "instanceType": "t4g.medium",
            "instanceState": "running",
            "availabilityZone": "ap-south-1b",
            "iamInstanceProfile": {
                "arn": "arn:aws:iam::123456789123:instance-profile/non-prod-example-kong-asg-profile",
                "id": "AIPA4MTWIKDYT4NYMNA5V",
            },
            "networkInterfaces": [
                {
                    "networkInterfaceId": "eni-096cdd9523f760b8c",
                    "privateIpAddress": "10.46.85.20",
                    "vpcId": "vpc-000352c9c5a314267",
                    "subnetId": "subnet-0a73db160e1614d8c",
                    "securityGroups": [
                        {"groupId": "sg-0003f0e606bd56ec2", "groupName": "non-prod-example-kong-asg-sg"}
                    ],
                }
            ],
        },
    },
    "service": {
        "featureName": "RuntimeMonitoring",
        "eventFirstSeen": "2026-02-26T01:34:02.282Z",
        "eventLastSeen": "2026-02-26T01:34:02.282Z",
        "count": 1,
        "runtimeDetails": {
            "process": {
                "name": "sh",
                "executablePath": "/usr/bin/dash",
                "pid": 3255,
                "euid": 0,
                "userId": 0,
                "user": "root",
                "namespacePid": 123,
                "pwd": "/",
                "parentUuid": "16a73d73-b18c-32c7-1201-a7b6f9799f7a",
                "lineage": [
                    {
                        "name": "nginx",
                        "executablePath": "/usr/local/openresty/nginx/sbin/nginx",
                        "pid": 3245,
                        "euid": 0,
                        "userId": 0,
                        "namespacePid": 113,
                    },
                    {
                        "name": "perl",
                        "executablePath": "/usr/bin/perl",
                        "pid": 3243,
                        "euid": 0,
                        "userId": 0,
                        "namespacePid": 111,
                    },
                    {
                        "name": "sh",
                        "executablePath": "/usr/bin/dash",
                        "pid": 3242,
                        "euid": 0,
                        "userId": 0,
                        "namespacePid": 110,
                    },
                    {
                        "name": "nginx",
                        "executablePath": "/usr/local/openresty/nginx/sbin/nginx",
                        "pid": 3240,
                        "euid": 0,
                        "userId": 0,
                        "namespacePid": 108,
                    },
                    {
                        "name": "perl",
                        "executablePath": "/usr/bin/perl",
                        "pid": 2914,
                        "euid": 0,
                        "userId": 0,
                        "namespacePid": 1,  # container escape indicator
                    },
                ],
            },
            "context": {"commandLineExample": "sh -c \"uname <options>\""},
        },
    },
}

# Pre-built triage result that satisfies all three forensics trigger conditions:
#   requires_escalation=True, calculated_risk=High, base_severity=High
SAMPLE_TRIAGE = {
    "finding_summary": "Root-privileged shell spawned via nginx→perl→sh chain in Kong ECS container with namespacePid=1 indicating potential container escape.",
    "resource": {
        "type": "ECSCluster",
        "id": "arn:aws:ecs:ap-south-1:123456789123:cluster/non-prod-example-kong",
        "region": "ap-south-1",
        "account_id": "123456789123",
        "environment_tags": {"Environment": "non-prod", "Project": "Example"},
        "public_exposure": False,
    },
    "threat_analysis": {
        "category": ["Command Execution", "Privilege Escalation", "Reconnaissance"],
        "attack_vector": "Network",
        "privilege_level": "Root",
        "persistence_detected": False,
        "lateral_movement_risk": True,
        "data_exfiltration_risk": False,
    },
    "risk_assessment": {
        "base_severity": "High",
        "calculated_risk": "High",
        "requires_escalation": True,
        "reasoning": "Root execution + suspicious process chain + container escape indicators warrant deep forensic investigation.",
        "blast_radius_estimate": "Potential EC2 host compromise and lateral movement across ECS cluster",
    },
    "business_impact": "Kong API gateway compromise could impact all downstream services and expose internal APIs.",
    "immediate_containment": [
        "Stop ECS task arn:aws:ecs:ap-south-1:123456789123:task/non-prod-example-kong/1dffc1bac9564c98b3b8b02b9412b939",
        "Restrict outbound traffic from sg-0003f0e606bd56ec2",
    ],
    "investigation_steps": [],
    "remediation_actions": [],
    "long_term_prevention": [],
    "automation_feasibility": {"can_auto_remediate": True, "recommended_automation": [], "risk_of_auto_remediation": "Medium"},
    "mitre_attack_mapping": ["T1059 - Command and Scripting Interpreter", "T1611 - Escape to Host"],
    "confidence_score": "88%",
}


def invoke(profile: str, region: str, agent_arn: str) -> None:
    session = boto3.Session(profile_name=profile, region_name=region)

    # Forensics agent takes ~80s — set read timeout well above that.
    # connect_timeout: time to establish TCP connection
    # read_timeout: time to wait for the first byte of the response stream
    client = session.client(
        "bedrock-agentcore",
        region_name=region,
        config=Config(
            connect_timeout=10,
            read_timeout=300,   # 5 minutes — covers the full agent execution
            retries={"max_attempts": 0},  # no retries on timeout, fail fast
        ),
    )

    payload = json.dumps({"finding": SAMPLE_FINDING, "triage": SAMPLE_TRIAGE})
    session_id = str(uuid.uuid4()) + str(uuid.uuid4())[:4]  # 33+ chars required

    print(f"\nInvoking forensics agent : {agent_arn}")
    print(f"Session ID               : {session_id}")
    print(f"Finding type             : {SAMPLE_FINDING['type']}")
    print(f"Triage risk              : {SAMPLE_TRIAGE['risk_assessment']['calculated_risk']} "
          f"(base: {SAMPLE_TRIAGE['risk_assessment']['base_severity']}, "
          f"escalation: {SAMPLE_TRIAGE['risk_assessment']['requires_escalation']})\n")

    response = client.invoke_agent_runtime(
        agentRuntimeArn=agent_arn,
        runtimeSessionId=session_id,
        payload=payload,
    )

    raw = response["response"].read().decode("utf-8")

    print("── Raw response ─────────────────────────────────────────")
    print(raw)

    try:
        parsed = json.loads(raw)

        # Agent returns {"forensics": {...}, "raw": "..."}
        if "forensics" in parsed:
            forensics = parsed["forensics"]
        elif "forensics_summary" in parsed:
            forensics = parsed
        else:
            print(f"\n⚠️  Unexpected response structure: {json.dumps(parsed, indent=2)}")
            return

        print("\n── Forensics Summary ────────────────────────────────────")
        print(f"Summary        : {forensics.get('forensics_summary', 'N/A')}")

        verdict = forensics.get("overall_verdict", {})
        print(f"\nVerdict")
        print(f"  Compromise   : {'🔴 CONFIRMED' if verdict.get('confirmed_compromise') else '🟡 Unconfirmed'}")
        print(f"  Attack Stage : {verdict.get('attack_stage', 'N/A')}")
        print(f"  Objectives   : {verdict.get('attacker_objectives', 'N/A')}")
        print(f"  Dwell Time   : {verdict.get('dwell_time_estimate', 'N/A')}")
        print(f"  Confidence   : {verdict.get('confidence', 'N/A')}")

        lineage = forensics.get("process_lineage_analysis", {})
        print(f"\nProcess Lineage")
        print(f"  Chain        : {lineage.get('chain', 'N/A')}")
        print(f"  Attack Pattern: {lineage.get('attack_pattern', 'N/A')}")
        print(f"  Root Exec    : {lineage.get('root_execution', 'N/A')}")
        print(f"  Escape Indic : {lineage.get('container_escape_indicators', 'N/A')}")

        container = forensics.get("container_security_posture", {})
        print(f"\nContainer Security")
        print(f"  Privileged   : {container.get('privileged_mode', 'N/A')}")
        print(f"  Host Network : {container.get('host_network', 'N/A')}")
        print(f"  Escape Risk  : {container.get('escape_feasibility', 'N/A')}")
        print(f"  Reasoning    : {container.get('escape_reasoning', 'N/A')}")

        iam = forensics.get("iam_blast_radius", {})
        print(f"\nIAM Blast Radius")
        print(f"  Instance Role: {iam.get('instance_role', 'N/A')}")
        print(f"  Blast Scope  : {iam.get('blast_radius_scope', 'N/A')}")
        print(f"  Can Escalate : {iam.get('can_escalate_privileges', 'N/A')}")
        print(f"  Can Lateral  : {iam.get('can_move_laterally', 'N/A')}")

        lateral = forensics.get("lateral_movement_assessment", {})
        persistence = forensics.get("persistence_assessment", {})
        print(f"\nLateral Movement : {'🔴 DETECTED' if lateral.get('detected') else '✅ None'}")
        print(f"Persistence      : {'🔴 DETECTED' if persistence.get('detected') else '✅ None'}")

        print(f"\nMITRE ATT&CK   : {', '.join(forensics.get('mitre_attack_mapping', []))}")
        print(f"Tools Used     : {', '.join(forensics.get('tools_used', []))}")

        print("\nPrioritized Actions:")
        for action in forensics.get("prioritized_actions", []):
            print(f"  {action.get('priority', '?')}. {action.get('action', '')}")

        gaps = forensics.get("data_gaps", [])
        if gaps:
            print(f"\nData Gaps ({len(gaps)}):")
            for gap in gaps:
                print(f"  • {gap}")

    except json.JSONDecodeError:
        print("\n⚠️  Response is not valid JSON — check agent logs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Test GuardDuty Deep Forensics agent")
    parser.add_argument("--profile",   default="default",    help="AWS profile name")
    parser.add_argument("--region",    default="ap-south-1", help="AWS region")
    parser.add_argument("--agent-arn", default=AGENT_ARN,    help="Forensics agent runtime ARN")
    args = parser.parse_args()

    invoke(args.profile, args.region, args.agent_arn)
