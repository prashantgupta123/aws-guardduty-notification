"""incident-context-writer Lambda.

Receives triage JSON from Step Functions and writes the incident context
to DynamoDB so the conversational AI can answer engineer questions.
"""

import json
import logging
import os
import uuid
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TABLE_NAME = os.environ.get("DYNAMODB_TABLE", "SecurityIncidentContext")
_ddb = boto3.resource("dynamodb")


def lambda_handler(event: dict, context) -> dict:
    """Write incident context to DynamoDB.

    Expected input (from Step Functions):
    {
        "finding_id": "...",
        "triage": { ...triage JSON... },
        "finding_detail": { ...raw GuardDuty detail... }
    }
    """
    logger.info("incident-context-writer invoked: %s", json.dumps(event))

    triage = event.get("triage", {})
    finding_detail = event.get("finding_detail", {})
    risk = triage.get("risk_assessment", {})
    resource = triage.get("resource", {})

    incident_id = event.get("finding_id") or finding_detail.get("id") or str(uuid.uuid4())

    item = {
        "incident_id": incident_id,
        "resource_id": resource.get("id", finding_detail.get("id", "unknown")),
        "resource_type": resource.get("type", finding_detail.get("resource", {}).get("resourceType", "unknown")),
        "threat_category": json.dumps(
            triage.get("threat_analysis", {}).get("category", [])
        ),
        "risk_level": risk.get("calculated_risk", "Unknown"),
        "description": triage.get("finding_summary", finding_detail.get("description", "")),
        "region": resource.get("region", finding_detail.get("region", os.environ.get("AWS_REGION", "us-east-1"))),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "requires_escalation": str(risk.get("requires_escalation", True)),
        "reasoning": risk.get("reasoning", ""),
        "immediate_containment": json.dumps(triage.get("immediate_containment", [])),
        "mitre_attack": json.dumps(triage.get("mitre_attack_mapping", [])),
        "confidence_score": str(triage.get("confidence_score", "")),
        "triage_raw": json.dumps(triage),
    }

    table = _ddb.Table(TABLE_NAME)
    table.put_item(Item=item)
    logger.info("Incident context written: incident_id=%s", incident_id)

    return {
        "incident_id": incident_id,
        "resource_id": item["resource_id"],
        "resource_type": item["resource_type"],
        "risk_level": item["risk_level"],
        "description": item["description"],
        "region": item["region"],
    }
