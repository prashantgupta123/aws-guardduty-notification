"""Test script to invoke the GuardDuty triage agent on AgentCore Runtime.

Usage:
    python test_invoke.py --profile finops --region ap-south-1
    python test_invoke.py --profile finops --region ap-south-1 --severity 8.5
"""

import argparse
import boto3
import json
import uuid


AGENT_ARN = "arn:aws:bedrock-agentcore:ap-south-1:123456789123:runtime/guardduty_triage_agent-gXiUXN3HRr"

# Sample GuardDuty finding — tweak severity/type to test different risk paths
SAMPLE_FINDING = {
    "version": "0",
    "id": "test-event-id",
    "detail-type": "GuardDuty Finding",
    "source": "aws.guardduty",
    "account": "123456789012",
    "time": "2025-01-15T10:30:00Z",
    "region": "ap-south-1",
    "detail": {
        "id": "test-finding-id",
        "type": "Backdoor:EC2/C&CActivity.B!DNS",
        "title": "EC2 instance is querying a domain associated with a known C&C server",
        "description": (
            "EC2 instance i-1234567890abcdef0 is querying a domain name associated "
            "with a known command and control server."
        ),
        "severity": 8.5,
        "resource": {
            "resourceType": "Instance",
            "instanceDetails": {
                "instanceId": "i-1234567890abcdef0",
                "instanceType": "t3.medium",
                "tags": [{"key": "Environment", "value": "production"}],
                "networkInterfaces": [
                    {
                        "publicIp": "203.0.113.42",
                        "privateIpAddress": "10.0.1.50",
                    }
                ],
            },
        },
        "service": {
            "count": 7,
            "action": {
                "actionType": "DNS_REQUEST",
                "dnsRequestAction": {"domain": "malicious-c2.example.com"},
            },
        },
        "createdAt": "2025-01-15T10:30:00.000Z",
        "updatedAt": "2025-01-15T10:30:00.000Z",
    },
}


def invoke(profile: str, region: str, severity: float) -> None:
    SAMPLE_FINDING["detail"]["severity"] = severity

    session = boto3.Session(profile_name=profile, region_name=region)
    client = session.client("bedrock-agentcore", region_name=region)

    prompt = (
        "Analyze the following GuardDuty finding and return the JSON risk assessment:\n\n"
        + json.dumps(SAMPLE_FINDING, indent=2)
    )
    payload = json.dumps({"prompt": prompt})
    session_id = str(uuid.uuid4()) + str(uuid.uuid4())[:4]  # 33+ chars required

    print(f"\nInvoking agent: {AGENT_ARN}")
    print(f"Session ID   : {session_id}")
    print(f"Severity     : {severity}\n")

    response = client.invoke_agent_runtime(
        agentRuntimeArn=AGENT_ARN,
        runtimeSessionId=session_id,
        payload=payload,
    )

    raw = response["response"].read().decode("utf-8")

    print("── Raw response ─────────────────────────────────────────")
    print(raw)

    try:
        parsed = json.loads(raw)

        # Agent returns {"triage": {...}, "raw": "..."}
        # triage is the fully parsed assessment dict
        if "triage" in parsed:
            triage = parsed["triage"]
        elif "finding_summary" in parsed:
            triage = parsed
        else:
            print(f"\n⚠️  Unexpected response structure: {json.dumps(parsed, indent=2)}")
            return

        print("\n── Triage Summary ───────────────────────────────────────")
        print(f"Summary        : {triage.get('finding_summary', 'N/A')}")

        risk = triage.get("risk_assessment", {})
        print(f"Base Severity  : {risk.get('base_severity', 'N/A')}")
        print(f"Calculated Risk: {risk.get('calculated_risk', 'N/A')}")
        print(f"Escalation     : {risk.get('requires_escalation', 'N/A')}")
        print(f"Blast Radius   : {risk.get('blast_radius_estimate', 'N/A')}")

        threat = triage.get("threat_analysis", {})
        print(f"Threat Category: {', '.join(threat.get('category', []))}")
        print(f"Attack Vector  : {threat.get('attack_vector', 'N/A')}")
        print(f"Privilege Level: {threat.get('privilege_level', 'N/A')}")

        print(f"\nBusiness Impact: {triage.get('business_impact', 'N/A')}")
        print(f"MITRE ATT&CK   : {', '.join(triage.get('mitre_attack_mapping', []))}")
        print(f"Confidence     : {triage.get('confidence_score', 'N/A')}")

        print("\nImmediate Containment:")
        for step in triage.get("immediate_containment", []):
            print(f"  • {step}")

    except json.JSONDecodeError:
        print("\n⚠️  Response is not valid JSON — check agent logs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Test GuardDuty triage agent")
    parser.add_argument("--profile",  default="default",   help="AWS profile name")
    parser.add_argument("--region",   default="ap-south-1", help="AWS region")
    parser.add_argument("--severity", default=8.5, type=float, help="Finding severity (0-10)")
    args = parser.parse_args()

    invoke(args.profile, args.region, args.severity)
