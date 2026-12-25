from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from aws_security_auditor.checks import s3 as s3_checks
from aws_security_auditor.checks.s3 import bucket_region, scan_s3


class FakeS3:
    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        if operation == "get_bucket_location":
            return {"LocationConstraint": None}
        raise ClientError({"Error": {"Code": "NoSuchBucketPolicy"}}, operation)


def test_s3_us_east_1_empty_location() -> None:
    assert bucket_region(FakeS3(), "bucket") == "us-east-1"  # type: ignore[arg-type]


class PublicBucketS3:
    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        if operation == "list_buckets":
            return {"Buckets": [{"Name": "bucket"}]}
        if operation == "get_bucket_location":
            return {"LocationConstraint": None}
        if operation == "get_bucket_acl":
            return {
                "Grants": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]
            }
        if operation == "get_bucket_policy_status":
            return {"PolicyStatus": {"IsPublic": True}}
        if operation == "get_public_access_block":
            return {"PublicAccessBlockConfiguration": {}}
        if operation == "get_bucket_versioning":
            return {}
        if operation == "get_bucket_logging":
            return {}
        if operation == "get_bucket_encryption":
            raise ClientError(
                {"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError"}},
                operation,
            )
        raise AssertionError(operation)


class PublicBlockEnabled:
    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }


def test_public_s3_bucket(monkeypatch) -> None:
    monkeypatch.setattr(
        s3_checks,
        "client",
        lambda _session, service, _region=None: (
            PublicBlockEnabled() if service == "s3control" else PublicBucketS3()
        ),
    )

    result = scan_s3(object(), PublicBucketS3(), "123")  # type: ignore[arg-type]
    assert {"S3_PUBLIC_ACL", "S3_PUBLIC_POLICY"} <= {f.check_id for f in result.findings}


ALL_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


class S3:
    """Clean bucket; responses can be overridden with a dict or an error code."""

    def __init__(self, **overrides: object):
        self.responses: dict[str, object] = {
            "list_buckets": {"Buckets": [{"Name": "bucket"}]},
            "get_bucket_location": {},
            "get_bucket_acl": {"Grants": []},
            "get_bucket_policy_status": "NoSuchBucketPolicy",
            "get_public_access_block": {"PublicAccessBlockConfiguration": ALL_ON},
            "get_bucket_encryption": {"ServerSideEncryptionConfiguration": {}},
            "get_bucket_versioning": {"Status": "Enabled"},
            "get_bucket_logging": {"LoggingEnabled": {}},
            **overrides,
        }

    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        response = self.responses[operation]
        if isinstance(response, str):
            raise ClientError({"Error": {"Code": response}}, operation)
        return response  # type: ignore[return-value]


def _scan(monkeypatch, bucket: S3, account: object = PublicBlockEnabled()):  # noqa: B008
    monkeypatch.setattr(
        s3_checks,
        "client",
        lambda _session, service, _region=None: account if service == "s3control" else bucket,
    )
    return scan_s3(object(), bucket, "123")  # type: ignore[arg-type]


def test_s3_not_configured_is_not_an_error(monkeypatch) -> None:
    result = _scan(monkeypatch, S3())

    assert result.findings == []
    assert result.errors == []


@pytest.mark.parametrize(
    "operation",
    [
        "get_bucket_acl",
        "get_bucket_policy_status",
        "get_bucket_encryption",
        "get_bucket_versioning",
        "get_bucket_logging",
    ],
)
def test_s3_access_denied_is_an_error_and_other_checks_continue(monkeypatch, operation) -> None:
    overrides: dict[str, object] = {
        "get_bucket_acl": {"Grants": [{"Grantee": {"URI": "http://acs/AllUsers"}}]},
        "get_bucket_policy_status": {"PolicyStatus": {"IsPublic": True}},
        "get_bucket_encryption": "ServerSideEncryptionConfigurationNotFoundError",
        "get_bucket_versioning": {},
        "get_bucket_logging": {},
    }
    result = _scan(monkeypatch, S3(**{**overrides, operation: "AccessDenied"}))

    assert len(result.findings) == 4
    assert len(result.errors) == 1
    assert operation in result.errors[0].message


NOT_SET = "NoSuchPublicAccessBlockConfiguration"
ACLS_ON = {"BlockPublicAcls": True, "IgnorePublicAcls": True}
POLICY_ON = {"BlockPublicPolicy": True, "RestrictPublicBuckets": True}


@pytest.mark.parametrize(
    ("account", "bucket", "findings", "errors"),
    [
        (ALL_ON, NOT_SET, 0, 0),
        (NOT_SET, ALL_ON, 0, 0),
        (ACLS_ON, POLICY_ON, 0, 0),
        (ACLS_ON, ACLS_ON, 1, 0),
        (NOT_SET, NOT_SET, 1, 0),
        (ALL_ON, "AccessDenied", 0, 0),
        ("AccessDenied", ALL_ON, 0, 0),
        (NOT_SET, "AccessDenied", 0, 1),
        ("AccessDenied", POLICY_ON, 0, 1),
        ("AccessDenied", "AccessDenied", 0, 2),
    ],
)
def test_s3_effective_public_access_block(monkeypatch, account, bucket, findings, errors) -> None:
    def level(value: object) -> S3:
        response = {"PublicAccessBlockConfiguration": value} if isinstance(value, dict) else value
        return S3(get_public_access_block=response)

    result = _scan(monkeypatch, level(bucket), level(account))

    assert [f.check_id for f in result.findings] == ["S3_PUBLIC_ACCESS_BLOCK_DISABLED"] * findings
    assert len(result.errors) == errors


@pytest.mark.parametrize("is_public", [True, False])
def test_s3_public_policy_uses_policy_status_only(monkeypatch, is_public) -> None:
    # S3 has no get_bucket_policy response, so reading the policy document would fail.
    result = _scan(
        monkeypatch, S3(get_bucket_policy_status={"PolicyStatus": {"IsPublic": is_public}})
    )

    assert [f.check_id for f in result.findings] == ["S3_PUBLIC_POLICY"] * is_public
    assert result.errors == []
