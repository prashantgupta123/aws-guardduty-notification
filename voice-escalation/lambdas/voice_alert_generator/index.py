"""voice-alert-generator Lambda.

Generates a human-readable security alert text, converts it to speech
via Amazon Polly, stores the MP3 in S3, and returns the S3 path.
"""

import json
import logging
import os
import uuid

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

AUDIO_BUCKET = os.environ["AUDIO_BUCKET"]
POLLY_VOICE = os.environ.get("POLLY_VOICE", "Joanna")

_polly = boto3.client("polly")
_s3 = boto3.client("s3")


def lambda_handler(event: dict, context) -> dict:
    """Generate voice alert audio and store in S3.

    Expected input (from Step Functions — output of incident-context-writer):
    {
        "incident_id": "...",
        "resource_id": "...",
        "resource_type": "...",
        "risk_level": "...",
        "description": "...",
        "region": "..."
    }
    """
    logger.info("voice-alert-generator invoked: %s", json.dumps(event))

    incident_id = event["incident_id"]
    resource_id = event.get("resource_id", "unknown resource")
    resource_type = event.get("resource_type", "resource")
    risk_level = event.get("risk_level", "High")
    region = event.get("region", "AWS")
    description = event.get("description", "")

    alert_text = _build_alert_text(incident_id, resource_id, resource_type, risk_level, region, description)
    logger.info("Alert text: %s", alert_text)

    # Convert to speech with Polly
    polly_response = _polly.synthesize_speech(
        Text=alert_text,
        OutputFormat="mp3",
        VoiceId=POLLY_VOICE,
        Engine="neural",
    )

    audio_key = f"alerts/{incident_id}/{uuid.uuid4()}.mp3"
    _s3.put_object(
        Bucket=AUDIO_BUCKET,
        Key=audio_key,
        Body=polly_response["AudioStream"].read(),
        ContentType="audio/mpeg",
    )

    s3_uri = f"s3://{AUDIO_BUCKET}/{audio_key}"
    s3_url = f"https://{AUDIO_BUCKET}.s3.amazonaws.com/{audio_key}"
    logger.info("Audio stored at: %s", s3_uri)

    return {
        **event,
        "alert_text": alert_text,
        "audio_s3_key": audio_key,
        "audio_s3_uri": s3_uri,
        "audio_s3_url": s3_url,
    }


def _build_alert_text(
    incident_id: str,
    resource_id: str,
    resource_type: str,
    risk_level: str,
    region: str,
    description: str,
) -> str:
    """Build a concise, voice-friendly alert message."""
    short_id = resource_id[-12:] if len(resource_id) > 12 else resource_id
    short_desc = description[:200] if description else "Suspicious activity detected."

    return (
        f"{risk_level} security alert detected in AWS region {region}. "
        f"Amazon GuardDuty has identified a threat on {resource_type} {short_id}. "
        f"{short_desc} "
        f"Incident reference: {incident_id}. "
        f"Please stay on the line. An AI security assistant will answer your questions."
    )
