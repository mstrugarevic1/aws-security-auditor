# AWS Security Auditor Report

- Account: `123456789012`
- ARN: `arn:aws:sts::123456789012:assumed-role/AwsSecurityAuditorReadOnly/aws-security-auditor`
- Regions scanned: 2

| Severity | Region | Service | Resource | Finding |
| --- | --- | --- | --- | --- |
| HIGH | eu-central-1 (Europe (Frankfurt)) | EC2 | sg-0a1b2c3d4e5f67890 | SSH open to the world |
| MEDIUM | us-east-1 (US East (N. Virginia)) | S3 | example-logs | S3 public access block disabled |
| LOW | eu-central-1 (Europe (Frankfurt)) | KMS | 11111111-2222-3333-4444-555555555555 | KMS key rotation is disabled |

## Summary

- Scanned regions: 2
- Checks executed: 75
- Resources inspected: 42
- HIGH: 1
- MEDIUM: 1
- LOW: 1
- Suppressed: 1
- Errors: 1
- Duration: 3.2s

## Suppressed findings

| Check ID | Region | Resource | Reason | Expires |
| --- | --- | --- | --- | --- |
| EC2_SG_OPEN_SSH | eu-central-1 (Europe (Frankfurt)) | sg-0123456789abcdef0 | Temporary vendor access | 2030-12-31 |
