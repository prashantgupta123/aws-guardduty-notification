# Security Audit Report

## Executive Summary

This security audit was conducted before committing the AWS GuardDuty AI-Powered Security Notification System to a public repository. The audit identified sensitive information that needs to be addressed before making the repository public.

**Audit Date:** March 23, 2026  
**Status:** ⚠️ REQUIRES ATTENTION - Sensitive data found

---

## 🔴 Critical Findings

### 1. Hardcoded AWS Account IDs in Example Files

**Location:** `bedrock-agentcore-runtime/examples/guardduty-event-example.json`

**Issue:** Real AWS account ID `123456789123` appears throughout the example file.

**Risk:** Medium - While this is an example file, it exposes your AWS account structure.

**Recommendation:** Replace with placeholder `123456789012` or `<AWS_ACCOUNT_ID>`

---

### 2. Hardcoded Agent ARNs in CloudFormation Template

**Location:** `cloudformation-template.yaml` (Lines 27-35)

**Issue:** 
```yaml
AgentCoreAgentArn:
  Default: 'arn:aws:bedrock-agentcore:ap-south-1:123456789123:runtime/guardduty_triage_agent-gXiUXN3HRr'
AgentCoreForensicsArn:
  Default: 'arn:aws:bedrock-agentcore:ap-south-1:123456789123:runtime/guardduty_forensics_agent-MkbOrWF2UR'
```

**Risk:** Medium - Exposes account ID and specific agent runtime IDs.

**Recommendation:** Remove default values or use placeholder account ID.

---

### 3. Email Addresses in CloudFormation Tags

**Location:** `cloudformation-template.yaml` (Multiple locations)

**Issue:**
```yaml
- Key: 'CreatedBy'
  Value: 'prashantgupta@cloudplatform.com'
- Key: 'Owner'
  Value: 'prashantgupta@cloudplatform.com'
```

**Risk:** Low - Personal email addresses exposed.

**Recommendation:** Replace with generic placeholders like `<YOUR_EMAIL>` or `devops@example.com`

---

### 4. Sensitive Placeholder Structure in input.json

**Location:** `input.json`

**Issue:** Contains template for AWS credentials, SMTP passwords, and email addresses.

**Risk:** Low - Already uses placeholders, but structure could be clearer.

**Recommendation:** Add clear documentation that this is a template file and should never contain real credentials.

---

## ✅ Good Security Practices Found

1. **No Hardcoded Credentials:** No actual AWS access keys, secret keys, or passwords found in code.

2. **Environment Variables:** Lambda function properly uses environment variables for sensitive configuration.

3. **Placeholder Pattern:** `input.json` uses clear placeholder syntax like `<aws_account_id>`.

4. **IAM Best Practices:** CloudFormation template uses least-privilege IAM policies.

5. **No Secrets in Code:** SMTP passwords, webhook URLs properly externalized.

6. **Example Files:** Forensics and triage examples use synthetic data.

---

## 📋 Detailed File-by-File Analysis

### Safe Files (No Issues)
- ✅ `lambda_function.py` - No hardcoded credentials
- ✅ `AWSSession.py` - Proper credential handling
- ✅ `Notification.py` - No sensitive data
- ✅ `requirements.txt` - Clean
- ✅ `bedrock-agentcore-runtime/triage_agent.py` - No sensitive data
- ✅ `bedrock-agentcore-runtime/forensics_agent.py` - No sensitive data
- ✅ `bedrock-agentcore-runtime/forensics_tools.py` - No sensitive data
- ✅ All voice-escalation Lambda functions - No sensitive data

### Files Requiring Changes
- ⚠️ `cloudformation-template.yaml` - Remove email addresses and account IDs from defaults
- ⚠️ `bedrock-agentcore-runtime/examples/guardduty-event-example.json` - Replace account ID
- ⚠️ `bedrock-agentcore-runtime/examples/forensics-agent-example.json` - Replace account ID
- ⚠️ `bedrock-agentcore-runtime/examples/triage-agent-example.json` - Replace account ID
- ⚠️ `voice-escalation/infrastructure/terraform.tfvars.example` - Already uses placeholders (OK)

---

## 🔧 Required Actions Before Commit

### Priority 1: Replace Account IDs
```bash
# Find all occurrences
grep -r "123456789123" .

# Replace with placeholder
find . -type f -name "*.json" -o -name "*.yaml" | xargs sed -i 's/123456789123/<AWS_ACCOUNT_ID>/g'
```

### Priority 2: Remove Email Addresses
Edit `cloudformation-template.yaml` and replace:
- `prashantgupta@cloudplatform.com` → `<YOUR_EMAIL>`

### Priority 3: Update Agent ARN Defaults
Edit `cloudformation-template.yaml`:
- Remove or genericize the default ARN values

### Priority 4: Add .gitignore
Create `.gitignore` to prevent accidental commits:
```
# Credentials and secrets
input.json
*.pem
*.key
*.env
.env.*

# Terraform
*.tfstate
*.tfstate.backup
.terraform/
terraform.tfvars

# Python
__pycache__/
*.pyc
*.pyo
*.egg-info/

# Lambda deployment
lambda-deployment.zip
package/

# IDE
.vscode/
.idea/
*.swp

# AWS
.aws/
credentials
config

# Logs
*.log
```

---

## 📝 Additional Recommendations

### 1. Add SECURITY.md
Create a security policy file explaining how to report vulnerabilities.

### 2. Add LICENSE
Choose an appropriate open-source license (MIT, Apache 2.0, etc.).

### 3. Update README
Add clear warnings about:
- Never committing `input.json` with real credentials
- Using AWS Secrets Manager or Parameter Store for production
- Rotating credentials after any accidental exposure

### 4. Pre-commit Hooks
Consider adding git pre-commit hooks to scan for:
- AWS access keys (pattern: `AKIA[0-9A-Z]{16}`)
- Private keys
- Email addresses
- Account IDs

### 5. Secrets Scanning
Run tools like:
- `git-secrets` (AWS)
- `truffleHog`
- `detect-secrets`

---

## 🎯 Compliance Checklist

- [ ] No AWS access keys or secret keys
- [ ] No passwords or API tokens
- [ ] No real AWS account IDs (use placeholders)
- [ ] No personal email addresses (use examples)
- [ ] No internal IP addresses or hostnames
- [ ] No database connection strings
- [ ] No webhook URLs with tokens
- [ ] `.gitignore` configured properly
- [ ] README updated with security warnings
- [ ] Example files use synthetic data only

---

## 📞 Contact

If you discover any security issues after this repository is made public, please report them responsibly to the repository maintainers.

---

**Audit Completed By:** Kiro AI Assistant  
**Next Review:** Before each major release
