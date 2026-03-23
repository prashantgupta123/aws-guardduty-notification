"""security-ai-assistant Lambda.

Fulfillment handler for the Amazon Lex SecuritySOCBot.
Retrieves incident context from DynamoDB, sends the engineer's question
to Claude 3 Sonnet via Bedrock, and returns a voice-friendly response.
"""

import json
import logging
import os

import boto3
from botocore.config import Config

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TABLE_NAME = os.environ.get("DYNAMODB_TABLE", "SecurityIncidentContext")
BEDROCK_MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "anthropic.claude-3-sonnet-20240229-v1:0")
MAX_TOKENS = int(os.environ.get("MAX_TOKENS", "512"))

_ddb = boto3.resource("dynamodb")
_bedrock = boto3.client(
    "bedrock-runtime",
    config=Config(connect_timeout=10, read_timeout=60),
)

SYSTEM_PROMPT = (
    "You are a cloud security assistant helping an engineer respond to an AWS GuardDuty incident. "
    "Use the provided incident context to answer questions clearly and concisely. "
    "Responses must be suitable for voice playback — no markdown, no bullet points, no special characters. "
    "Keep answers under 3 sentences. If you don't know something, say so briefly."
)


def lambda_handler(event: dict, context) -> dict:
    """Lex fulfillment handler.

    Lex passes the session attributes (incidentId) and the transcribed
    utterance. We look up the incident, ask Bedrock, and return the
    spoken response back to Lex.
    """
    logger.info("security-ai-assistant invoked: %s", json.dumps(event))

    # Extract question and incident ID from Lex event
    intent_name = event.get("sessionState", {}).get("intent", {}).get("name", "AskQuestion")
    session_attrs = event.get("sessionState", {}).get("sessionAttributes", {})
    incident_id = session_attrs.get("incidentId", "")

    # Get the user's question from the input transcript
    question = event.get("inputTranscript", "")
    if not question:
        slots = event.get("sessionState", {}).get("intent", {}).get("slots", {})
        question = _extract_slot_value(slots, "Question") or "What is the current threat?"

    logger.info("Intent=%s IncidentId=%s Question=%s", intent_name, incident_id, question)

    # Retrieve incident context from DynamoDB
    context_text = _get_incident_context(incident_id)

    # Ask Bedrock
    answer = _ask_bedrock(question, context_text)

    # Return Lex response
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent_name, "state": "Fulfilled"},
            "sessionAttributes": session_attrs,
        },
        "messages": [
            {
                "contentType": "PlainText",
                "content": answer,
            }
        ],
    }


def _get_incident_context(incident_id: str) -> str:
    """Fetch incident context from DynamoDB and format as text."""
    if not incident_id:
        return "No incident context available."

    try:
        table = _ddb.Table(TABLE_NAME)
        response = table.get_item(Key={"incident_id": incident_id})
        item = response.get("Item")
        if not item:
            return f"No context found for incident {incident_id}."

        threats = json.loads(item.get("threat_category", "[]"))
        containment = json.loads(item.get("immediate_containment", "[]"))
        mitre = json.loads(item.get("mitre_attack", "[]"))

        return (
            f"Incident ID: {item['incident_id']}\n"
            f"Resource: {item['resource_type']} {item['resource_id']}\n"
            f"Region: {item['region']}\n"
            f"Risk Level: {item['risk_level']}\n"
            f"Threat Categories: {', '.join(threats)}\n"
            f"Description: {item['description']}\n"
            f"Reasoning: {item.get('reasoning', '')}\n"
            f"Immediate Containment Steps: {'; '.join(containment[:3])}\n"
            f"MITRE ATT&CK: {', '.join(mitre[:4])}\n"
            f"Confidence: {item.get('confidence_score', 'N/A')}\n"
            f"Timestamp: {item['timestamp']}"
        )
    except Exception as exc:
        logger.error("DynamoDB lookup failed: %s", exc)
        return "Incident context temporarily unavailable."


def _ask_bedrock(question: str, context_text: str) -> str:
    """Send question + context to Claude 3 Sonnet and return spoken answer."""
    user_message = (
        f"Incident Context:\n{context_text}\n\n"
        f"Engineer Question: {question}"
    )

    body = json.dumps({
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": MAX_TOKENS,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user_message}],
    })

    try:
        response = _bedrock.invoke_model(
            modelId=BEDROCK_MODEL_ID,
            contentType="application/json",
            accept="application/json",
            body=body,
        )
        result = json.loads(response["body"].read())
        answer = result["content"][0]["text"].strip()
        logger.info("Bedrock answer: %s", answer)
        return answer
    except Exception as exc:
        logger.error("Bedrock invocation failed: %s", exc)
        return "I'm unable to retrieve that information right now. Please check the incident dashboard."


def _extract_slot_value(slots: dict, slot_name: str) -> str:
    """Safely extract a slot value from Lex V2 slot structure."""
    slot = slots.get(slot_name, {})
    if not slot:
        return ""
    value = slot.get("value", {})
    return value.get("interpretedValue") or value.get("originalValue", "")
