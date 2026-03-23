# Security Policy

## Reporting Security Vulnerabilities

We take the security of this project seriously. If you discover a security vulnerability, please follow these steps:

### 🔒 Private Disclosure

**DO NOT** open a public GitHub issue for security vulnerabilities.

Instead, please report security issues by:
1. Opening a private security advisory on GitHub
2. Or emailing the maintainers directly (see repository contact info)

### 📋 What to Include

When reporting a vulnerability, please include:
- Description of the vulnerability
- Steps to reproduce the issue
- Potential impact
- Suggested fix (if available)
- Your contact information for follow-up

### ⏱️ Response Timeline

- **Initial Response**: Within 48 hours
- **Status Update**: Within 7 days
- **Fix Timeline**: Depends on severity (Critical: 7 days, High: 14 days, Medium: 30 days)

## Security Best Practices

### 🔐 Credential Management

**Never commit sensitive information:**
- AWS access keys or secret keys
- SMTP passwords
- API tokens or webhook URLs with secrets
- Real AWS account IDs
- Personal email addresses
- Internal IP addresses or hostnames

**Use secure credential storage:**
- AWS Secrets Manager for production credentials
- AWS Systems Manager Parameter Store for configuration
- IAM roles instead of access keys where possible
- Environment variables for Lambda configuration

### 🛡️ Deployment Security

**Before deploying to production:**
1. Review all IAM policies for least privilege
2. Enable CloudTrail logging
3. Configure VPC endpoints for AWS services
4. Enable encryption at rest and in transit
5. Set up CloudWatch alarms for security events
6. Review and test incident response procedures

### 📊 Monitoring and Auditing

**Enable comprehensive logging:**
- CloudWatch Logs for all Lambda functions
- VPC Flow Logs for network traffic
- GuardDuty for threat detection
- CloudTrail for API activity
- Bedrock AgentCore runtime logs

**Set up alerts for:**
- Lambda execution errors
- IAM policy changes
- Unusual API activity
- Failed authentication attempts
- High-severity GuardDuty findings

### 🔍 Code Security

**Development practices:**
- Run `git-secrets` or similar tools before commits
- Review `.gitignore` to prevent credential leaks
- Use pre-commit hooks for security scanning
- Keep dependencies updated
- Review third-party library security advisories

**Testing:**
- Test with synthetic data only
- Never use production credentials in development
- Sanitize logs before sharing
- Review CloudFormation templates for hardcoded values

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| Latest  | :white_check_mark: |
| < 1.0   | :x:                |

## Known Security Considerations

### Lambda Execution Role

The Lambda function requires:
- `bedrock-agentcore:InvokeAgentRuntime` - To call AI agents
- `sns:Publish` - To send SNS notifications
- `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents` - For CloudWatch Logs

The Forensics Agent additionally requires read-only access to:
- EC2, ECS, IAM, CloudTrail, VPC, CloudWatch Logs

**Review these permissions** and restrict to specific resources where possible.

### Data Sensitivity

GuardDuty findings may contain:
- Resource identifiers (instance IDs, ARNs)
- IP addresses and network information
- IAM role names and policies
- Process execution details
- Container configurations

**Ensure notification channels are secured:**
- Use encrypted email (TLS)
- Restrict Google Chat space access
- Limit SNS topic subscriptions
- Consider data retention policies

### Third-Party Dependencies

This project uses:
- `boto3` - AWS SDK for Python
- `requests` - HTTP library
- `strands` - AWS Strands Agents SDK

**Keep dependencies updated** and monitor for security advisories.

## Security Audit

A comprehensive security audit is available in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

**Before committing code:**
1. Review the security audit checklist
2. Run credential scanning tools
3. Verify no sensitive data in commits
4. Test with example/synthetic data only

## Compliance

This project is designed to support:
- AWS Well-Architected Framework (Security Pillar)
- Principle of Least Privilege
- Defense in Depth
- Encryption at Rest and in Transit

**For regulated environments**, additional controls may be required:
- Data residency requirements
- Audit logging retention
- Encryption key management
- Access control policies

## Contact

For security concerns:
- Open a private security advisory on GitHub
- Review existing security documentation
- Check AWS security best practices

---

**Last Updated:** March 23, 2026  
**Next Review:** Quarterly or after significant changes
