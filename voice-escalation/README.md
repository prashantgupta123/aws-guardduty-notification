# AI Voice SOC Escalation System

Extends the existing GuardDuty triage pipeline with an automated voice call
to the on-call engineer when `requires_escalation = true`.

## Architecture

```
GuardDuty Finding
      │
      ▼
EventBridge Rule
      │
      ▼
Lambda (lambda_function.py)  ──────────────────────────────────────────────────┐
      │                                                                         │
      ▼                                                                         │
Bedrock AgentCore                                                               │
  Triage Agent                                                                  │
      │                                                                         │
      │  requires_escalation = true                                             │
      ▼                                                                         │
Step Functions ─── CheckEscalationFlag                                         │
  State Machine          │                                                      │
      │                  ▼                                                      │
      │         WriteIncidentContext                                            │
      │           (Lambda → DynamoDB)                                          │
      │                  │                                                      │
      │                  ▼                                                      │
      │         GenerateVoiceAlert                                              │
      │           (Lambda → Polly → S3)                                        │
      │                  │                                                      │
      │                  ▼                                                      │
      │         TriggerOutboundCall                                             │
      │           (Lambda → Amazon Connect)                                    │
      │                  │                                                      │
      │                  ▼                                                      │
      │         Engineer Phone Rings                                            │
      │                  │                                                      │
      │                  ▼                                                      │
      │         Contact Flow plays audio alert                                  │
      │                  │                                                      │
      │                  ▼                                                      │
      │         Amazon Lex (SecuritySOCBot)                                     │
      │           speech-to-intent                                              │
      │                  │                                                      │
      │                  ▼                                                      │
      │         Lambda (security-ai-assistant)                                  │
      │           DynamoDB lookup + Bedrock Claude 3 Sonnet                    │
      │                  │                                                      │
      │                  ▼                                                      │
      └──────────── Polly speaks answer back to engineer ──────────────────────┘
```

## File Structure

```
voice-escalation/
├── lambdas/
│   ├── incident_context_writer/index.py   # Writes triage data to DynamoDB
│   ├── voice_alert_generator/index.py     # Polly TTS → S3
│   ├── connect_call_trigger/index.py      # Triggers Amazon Connect outbound call
│   └── security_ai_assistant/index.py    # Lex fulfillment → Bedrock → spoken answer
├── step-functions/
│   └── state-machine.json                 # Escalation workflow definition
├── lex/
│   └── bot-definition.json                # SecuritySOCBot intents and utterances
├── connect/
│   └── contact-flow.json                  # Amazon Connect contact flow
├── infrastructure/
│   ├── main.tf                            # S3, DynamoDB, IAM, CloudWatch
│   ├── lambdas.tf                         # Lambda functions + Step Functions
│   ├── variables.tf
│   ├── outputs.tf
│   └── terraform.tfvars.example
└── deploy.sh                              # End-to-end deployment script
```

## Prerequisites

- Terraform >= 1.5
- AWS CLI configured
- Amazon Connect instance already created with a claimed phone number
- Bedrock model access enabled for `anthropic.claude-3-sonnet-20240229-v1:0`

## Deployment

### 1. Configure variables

```bash
cd voice-escalation/infrastructure
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your Connect instance ID, phone numbers, etc.
```

### 2. Deploy infrastructure

```bash
cd voice-escalation
chmod +x deploy.sh
./deploy.sh --region ap-south-1
```

### 3. Import the Connect contact flow

In the AWS Console:
- Go to Amazon Connect → Your instance → Contact flows
- Click Import and upload `connect/contact-flow.json`
- Note the contact flow ID and update `terraform.tfvars`
- Run `terraform apply` again

### 4. Set up the Lex bot

In the AWS Console:
- Create a new Lex V2 bot named `SecuritySOCBot`
- Use `lex/bot-definition.json` as reference for intents and utterances
- Set the fulfillment Lambda to `guardduty-voice-soc-security-ai-assistant`
- Create an alias named `PROD` and build the bot
- Associate the bot alias with your Connect instance

### 5. Add env var to existing Lambda

The deploy script does this automatically. If doing it manually:

```bash
aws lambda update-function-configuration \
  --function-name <YOUR_GUARDDUTY_LAMBDA> \
  --environment 'Variables={ESCALATION_STATE_MACHINE_ARN=<STATE_MACHINE_ARN>}'
```

## DynamoDB Schema

Table: `SecurityIncidentContext`

| Field                | Type   | Description                          |
|----------------------|--------|--------------------------------------|
| incident_id (PK)     | String | GuardDuty finding ID                 |
| resource_id          | String | Affected resource identifier         |
| resource_type        | String | EC2 / ECSCluster / S3 etc.           |
| threat_category      | String | JSON array of threat categories      |
| risk_level           | String | Low / Medium / High / Critical       |
| description          | String | Human-readable finding summary       |
| region               | String | AWS region                           |
| timestamp            | String | ISO 8601 UTC                         |
| reasoning            | String | Triage agent reasoning               |
| immediate_containment| String | JSON array of containment steps      |
| mitre_attack         | String | JSON array of MITRE ATT&CK mappings  |
| confidence_score     | String | Triage confidence percentage         |
| triage_raw           | String | Full triage JSON for deep Q&A        |

## Bedrock Prompt

The `security-ai-assistant` Lambda uses this system prompt with Claude 3 Sonnet:

> You are a cloud security assistant helping an engineer respond to an AWS GuardDuty incident.
> Use the provided incident context to answer questions clearly and concisely.
> Responses must be suitable for voice playback — no markdown, no bullet points, no special characters.
> Keep answers under 3 sentences.

## Sample Engineer Questions

- "What instance is affected?"
- "What is the threat?"
- "What should I do?"
- "Who owns this instance?"
- "Is there lateral movement?"
- "What MITRE techniques are involved?"
- "What is the blast radius?"
- "Should I isolate the resource?"

## File Structure

```
voice-escalation/
├── lambdas/
│   ├── incident_context_writer/index.py   # Writes triage data to DynamoDB
│   ├── voice_alert_generator/index.py     # Polly TTS → S3
│   ├── connect_call_trigger/index.py      # Triggers Amazon Connect outbound call
│   └── security_ai_assistant/index.py    # Lex fulfillment → Bedrock → spoken answer
├── step-functions/
│   └── state-machine.json                 # Escalation workflow definition
├── lex/
│   └── bot-definition.json                # SecuritySOCBot intents and utterances
├── connect/
│   └── contact-flow.json                  # Amazon Connect contact flow
├── infrastructure/
│   ├── main.tf                            # S3, DynamoDB, IAM, CloudWatch
│   ├── lambdas.tf                         # Lambda functions + Step Functions
│   ├── variables.tf
│   ├── outputs.tf
│   └── terraform.tfvars.example
└── deploy.sh                              # End-to-end deployment script
```

## Prerequisites

- Terraform >= 1.5
- AWS CLI configured
- Amazon Connect instance already created with a claimed phone number
- Bedrock model access enabled for `anthropic.claude-3-sonnet-20240229-v1:0`

## Deployment

### 1. Configure variables

```bash
cd voice-escalation/infrastructure
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your Connect instance ID, phone numbers, etc.
```

### 2. Deploy infrastructure

```bash
cd voice-escalation
chmod +x deploy.sh
./deploy.sh --region ap-south-1
```

### 3. Import the Connect contact flow

In the AWS Console:
- Go to Amazon Connect → Your instance → Contact flows
- Click Import and upload `connect/contact-flow.json`
- Note the contact flow ID and update `terraform.tfvars`
- Run `terraform apply` again

### 4. Set up the Lex bot

In the AWS Console:
- Create a new Lex V2 bot named `SecuritySOCBot`
- Use `lex/bot-definition.json` as reference for intents and utterances
- Set the fulfillment Lambda to `guardduty-voice-soc-security-ai-assistant`
- Create an alias named `PROD` and build the bot
- Associate the bot alias with your Connect instance

### 5. Add env var to existing Lambda

The deploy script does this automatically. If doing it manually:

```bash
aws lambda update-function-configuration \
  --function-name <YOUR_GUARDDUTY_LAMBDA> \
  --environment 'Variables={ESCALATION_STATE_MACHINE_ARN=<STATE_MACHINE_ARN>}'
```

## DynamoDB Schema — SecurityIncidentContext

| Field                 | Type   | Description                          |
|-----------------------|--------|--------------------------------------|
| incident_id (PK)      | String | GuardDuty finding ID                 |
| resource_id           | String | Affected resource identifier         |
| resource_type         | String | EC2 / ECSCluster / S3 etc.           |
| threat_category       | String | JSON array of threat categories      |
| risk_level            | String | Low / Medium / High / Critical       |
| description           | String | Human-readable finding summary       |
| region                | String | AWS region                           |
| timestamp             | String | ISO 8601 UTC                         |
| reasoning             | String | Triage agent reasoning               |
| immediate_containment | String | JSON array of containment steps      |
| mitre_attack          | String | JSON array of MITRE ATT&CK mappings  |
| confidence_score      | String | Triage confidence percentage         |
| triage_raw            | String | Full triage JSON for deep Q&A        |

## Bedrock Prompt (Claude 3 Sonnet)

> You are a cloud security assistant helping an engineer respond to an AWS GuardDuty incident.
> Use the provided incident context to answer questions clearly and concisely.
> Responses must be suitable for voice playback — no markdown, no bullet points, no special characters.
> Keep answers under 3 sentences.

## Sample Engineer Questions During Call

- "What instance is affected?"
- "What is the threat?"
- "What should I do?"
- "Who owns this instance?"
- "Is there lateral movement?"
- "What MITRE techniques are involved?"
- "What is the blast radius?"
- "Should I isolate the resource?"
