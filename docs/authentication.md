# Authentication

Supported authentication:

- default boto3 credential chain
- named AWS profile with `--profile`
- STS AssumeRole with `--role-arn` and optional `--external-id`

Recommended approach: use a dedicated read-only role.

```bash
aws-security-auditor scan \
  --role-arn arn:aws:iam::123456789012:role/AwsSecurityAuditorReadOnly
```

Example trust policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
      "Action": "sts:AssumeRole"
    }
  ]
}
```

The tool does not require administrator permissions. Attach
[examples/iam-policy.json](../examples/iam-policy.json) to the audit role: it allows only the
List, Get and Describe actions that the tool calls. The actions apply to `"Resource": "*"` because
the scan covers the whole account.

With `--role-arn`, the calling identity also needs `sts:AssumeRole` on that role.
`sts:GetCallerIdentity` needs no permission.

If the role lacks a permission, the affected check is reported as a scan error. With `--fail-on`,
scan errors make the command exit with code `2`; see [Exit codes](usage.md#exit-codes).

Before scanning it calls `sts:GetCallerIdentity` and displays the account ID, ARN, selected
profile or assumed role, and region count. It never prints credentials, tokens, or secrets.
