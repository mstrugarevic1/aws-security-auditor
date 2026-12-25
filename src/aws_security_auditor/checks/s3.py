from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from aws_security_auditor.auth import client
from aws_security_auditor.checks.base import CheckResult
from aws_security_auditor.models import Finding, ScanError, Severity
from aws_security_auditor.readonly_client import ReadOnlyAwsClient

PUBLIC_ACCESS_BLOCK_SETTINGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def bucket_region(s3: ReadOnlyAwsClient, bucket: str) -> str:
    response = s3.call("get_bucket_location", Bucket=bucket)
    return response.get("LocationConstraint") or "us-east-1"


def scan_s3(session: Any, account_s3: ReadOnlyAwsClient, account_id: str) -> CheckResult:
    result = CheckResult(checks=6)
    try:
        buckets = account_s3.call("list_buckets").get("Buckets", [])
    except (ClientError, BotoCoreError) as exc:
        return CheckResult(
            errors=[ScanError("S3", "global", f"S3 bucket enumeration skipped: {exc}")]
        )

    result.resources += len(buckets)
    s3control = client(session, "s3control", "us-east-1")
    account_block = _public_access_block(s3control, AccountId=account_id)
    for bucket_info in buckets:
        bucket = bucket_info.get("Name")
        if not bucket:
            continue
        try:
            region = bucket_region(account_s3, bucket)
            s3 = client(session, "s3", region)
            _bucket_findings(s3, bucket, region, account_block, result)
        except (ClientError, BotoCoreError, KeyError, TypeError, json.JSONDecodeError) as exc:
            result.errors.append(ScanError("S3", "global", f"{bucket} skipped: {exc}"))
    return result


def _read(
    s3: ReadOnlyAwsClient,
    operation: str,
    result: CheckResult,
    region: str,
    not_configured: str = "",
    **kwargs: Any,
) -> dict[str, Any] | None:
    """Return the response, {} if not configured, or None after recording an error."""
    try:
        return s3.call(operation, **kwargs)
    except (ClientError, BotoCoreError) as exc:
        if isinstance(exc, ClientError) and _error_code(exc) == not_configured:
            return {}
        target = kwargs.get("Bucket", "account")
        result.errors.append(ScanError("S3", region, f"{target} {operation} skipped: {exc}"))
        return None


def _public_access_block(
    api: ReadOnlyAwsClient, **kwargs: str
) -> dict[str, Any] | ClientError | BotoCoreError:
    """Return the settings, {} if not configured, or the error if they could not be read."""
    try:
        response = api.call("get_public_access_block", **kwargs)
    except (ClientError, BotoCoreError) as exc:
        if (
            isinstance(exc, ClientError)
            and _error_code(exc) == "NoSuchPublicAccessBlockConfiguration"
        ):
            return {}
        return exc
    return dict(response.get("PublicAccessBlockConfiguration", {}))


def _public_access_block_findings(
    account_block: dict[str, Any] | ClientError | BotoCoreError,
    bucket_block: dict[str, Any] | ClientError | BotoCoreError,
    bucket: str,
    region: str,
    result: CheckResult,
) -> None:
    levels = (account_block, bucket_block)
    readable = [level for level in levels if isinstance(level, dict)]
    if all(
        any(level.get(setting) is True for level in readable)
        for setting in PUBLIC_ACCESS_BLOCK_SETTINGS
    ):
        return
    unreadable = [level for level in levels if not isinstance(level, dict)]
    if unreadable:
        for exc in unreadable:
            result.errors.append(
                ScanError("S3", region, f"{bucket} public access block check skipped: {exc}")
            )
        return
    result.findings.append(
        _finding(
            Severity.MEDIUM,
            "S3_PUBLIC_ACCESS_BLOCK_DISABLED",
            region,
            bucket,
            "S3 public access block disabled",
        )
    )


def _bucket_findings(
    s3: ReadOnlyAwsClient,
    bucket: str,
    region: str,
    account_block: dict[str, Any] | ClientError | BotoCoreError,
    result: CheckResult,
) -> None:
    findings = result.findings
    acl = _read(s3, "get_bucket_acl", result, region, Bucket=bucket)
    if acl is not None and _acl_public(acl):
        findings.append(
            _finding(Severity.HIGH, "S3_PUBLIC_ACL", region, bucket, "Public S3 bucket ACL")
        )
    if _policy_public(s3, bucket, region, result):
        findings.append(
            _finding(Severity.HIGH, "S3_PUBLIC_POLICY", region, bucket, "Public S3 bucket policy")
        )
    _public_access_block_findings(
        account_block, _public_access_block(s3, Bucket=bucket), bucket, region, result
    )
    encryption = _read(
        s3,
        "get_bucket_encryption",
        result,
        region,
        "ServerSideEncryptionConfigurationNotFoundError",
        Bucket=bucket,
    )
    if encryption == {}:
        findings.append(
            _finding(
                Severity.MEDIUM,
                "S3_DEFAULT_ENCRYPTION_MISSING",
                region,
                bucket,
                "S3 encryption missing",
            )
        )
    versioning = _read(s3, "get_bucket_versioning", result, region, Bucket=bucket)
    if versioning is not None and versioning.get("Status") != "Enabled":
        findings.append(
            _finding(
                Severity.LOW, "S3_VERSIONING_DISABLED", region, bucket, "S3 versioning disabled"
            )
        )
    logging = _read(s3, "get_bucket_logging", result, region, Bucket=bucket)
    if logging is not None and "LoggingEnabled" not in logging:
        findings.append(
            _finding(
                Severity.LOW,
                "S3_ACCESS_LOGGING_DISABLED",
                region,
                bucket,
                "S3 access logging disabled",
            )
        )


def _finding(severity: Severity, check_id: str, region: str, bucket: str, title: str) -> Finding:
    return Finding(
        severity,
        check_id,
        "S3",
        region,
        bucket,
        title,
        title,
        "Review bucket configuration and restrict public access unless explicitly required.",
    )


def _acl_public(acl: dict[str, Any]) -> bool:
    return any(
        g.get("Grantee", {}).get("URI", "").endswith(("AllUsers", "AuthenticatedUsers"))
        for g in acl.get("Grants", [])
    )


def _policy_public(
    s3: ReadOnlyAwsClient, bucket: str, region: str, result: CheckResult
) -> bool:
    status = _read(
        s3, "get_bucket_policy_status", result, region, "NoSuchBucketPolicy", Bucket=bucket
    )
    if not status:
        return False
    if status.get("PolicyStatus", {}).get("IsPublic") is True:
        return True
    response = _read(s3, "get_bucket_policy", result, region, "NoSuchBucketPolicy", Bucket=bucket)
    policy = json.loads((response or {}).get("Policy", "{}"))
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return any(s.get("Effect") == "Allow" and s.get("Principal") == "*" for s in statements)


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))
