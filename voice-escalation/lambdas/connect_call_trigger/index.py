"""connect-call-trigger Lambda.

Triggers an outbound call via Amazon Connect to the on-call engineer.
The contact flow plays the Polly audio alert and then routes to the
Lex-powered AI assistant for interactive Q&A.

IMPORTANT — Amazon Connect region:
  Amazon Connect is NOT available in ap-south-1 (Mumbai). The Connect
  instance must be created in a supported region such as ap-southeast-1
  (Singapore). This Lambda calls Connect cross-region by explicitly
  setting CONNECT_REGION (defaults to ap-southeast-1).
  The Lambda itself continues to run in ap-south-1 alongside the rest
  of the GuardDuty pipeline.
"""

import json
import logging
import os

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

CONNECT_INSTANCE_ID = os.environ["CONNECT_INSTANCE_ID"]
CONNECT_CONTACT_FLOW_ID = os.environ["CONNECT_CONTACT_FLOW_ID"]
CONNECT_SOURCE_PHONE = os.environ["CONNECT_SOURCE_PHONE"]       # E.164 e.g. +6512345678
ONCALL_PHONE_NUMBER = os.environ["ONCALL_PHONE_NUMBER"]         # E.164 e.g. +919876543210
# Connect is unavailable in ap-south-1 — use the region where your instance lives
CONNECT_REGION = os.environ.get("CONNECT_REGION", "us-east-1")

_connect = boto3.client("connect", region_name=CONNECT_REGION)


def lambda_handler(event: dict, context) -> dict:
    """Trigger outbound call to on-call engineer.

    Expected input (from Step Functions — output of voice-alert-generator):
    {
        "incident_id": "...",
        "audio_s3_url": "...",
        "risk_level": "...",
        "resource_id": "...",
        ...
    }
    """
    logger.info("connect-call-trigger invoked: %s", json.dumps(event))

    incident_id = event["incident_id"]
    audio_s3_url = event.get("audio_s3_url", "")
    risk_level = event.get("risk_level", "High")

    # Pass attributes into the contact flow so it can use them
    attributes = {
        "incidentId": incident_id,
        "audioUrl": audio_s3_url,
        "riskLevel": risk_level,
        "resourceId": event.get("resource_id", ""),
        "resourceType": event.get("resource_type", ""),
        "region": event.get("region", ""),
    }

    response = _connect.start_outbound_voice_contact(
        DestinationPhoneNumber=ONCALL_PHONE_NUMBER,
        ContactFlowId=CONNECT_CONTACT_FLOW_ID,
        InstanceId=CONNECT_INSTANCE_ID,
        SourcePhoneNumber=CONNECT_SOURCE_PHONE,
        Attributes=attributes,
    )

    contact_id = response["ContactId"]
    logger.info("Outbound call initiated: ContactId=%s IncidentId=%s", contact_id, incident_id)

    return {
        **event,
        "contact_id": contact_id,
        "call_status": "initiated",
    }
