from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest

from aws_security_auditor.readonly_client import (
    ALLOWED_OPERATIONS,
    ReadOnlyAwsClient,
    UnsafeAwsOperationError,
)


class FakeClient:
    called = False

    def delete_volume(self, **kwargs: object) -> None:
        self.called = True


def test_mutating_operation_rejected_locally() -> None:
    fake = FakeClient()
    client = ReadOnlyAwsClient("ec2", fake)

    with pytest.raises(UnsafeAwsOperationError):
        client.call("delete_volume", VolumeId="vol-1")

    assert fake.called is False


def test_source_has_no_prohibited_boto3_method_names() -> None:
    prohibited = (
        "create",
        "delete",
        "update",
        "modify",
        "put",
        "start",
        "stop",
        "terminate",
        "attach",
        "detach",
        "authorize",
        "revoke",
        "associate",
        "disassociate",
        "enable",
        "disable",
        "tag",
        "untag",
    )
    operations = {
        operation
        for allowed in ALLOWED_OPERATIONS.values()
        for operation in allowed
        if operation != "assume_role"
    }
    assert not [
        operation
        for operation in operations
        if any(part in operation.split("_") for part in prohibited)
    ]


def test_elbv2_service_name_is_boto3_name() -> None:
    assert "elbv2" in ALLOWED_OPERATIONS
    assert "elasticloadbalancingv2" not in ALLOWED_OPERATIONS


def test_new_readonly_operations_are_allowed() -> None:
    assert {"describe_flow_logs", "describe_vpcs"} <= ALLOWED_OPERATIONS["ec2"]
    assert {"list_functions", "list_function_url_configs"} <= ALLOWED_OPERATIONS["lambda"]
    assert {
        "list_clusters",
        "list_services",
        "describe_services",
        "describe_task_definition",
    } <= ALLOWED_OPERATIONS["ecs"]
    assert {
        "list_clusters",
        "describe_cluster",
        "list_nodegroups",
        "describe_nodegroup",
    } <= ALLOWED_OPERATIONS["eks"]
    assert {"list_secrets"} <= ALLOWED_OPERATIONS["secretsmanager"]
    assert {"list_analyzers"} <= ALLOWED_OPERATIONS["accessanalyzer"]


def test_allowed_operations_exist_in_boto3() -> None:
    session = boto3.Session("test", "test", region_name="us-east-1")
    for service, operations in ALLOWED_OPERATIONS.items():
        known = session.client(service).meta.method_to_api_mapping
        assert operations <= set(known), service


def test_example_iam_policy_matches_allowed_operations() -> None:
    prefixes = {
        "accessanalyzer": "access-analyzer",
        "elbv2": "elasticloadbalancing",
        "s3control": "s3",
    }
    renamed = {
        "s3:GetBucketEncryption": "s3:GetEncryptionConfiguration",
        "s3:GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock",
        "s3:ListBuckets": "s3:ListAllMyBuckets",
        "s3control:GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock",
    }
    session = boto3.Session("test", "test", region_name="us-east-1")
    expected = set()
    for service, operations in ALLOWED_OPERATIONS.items():
        if service == "sts":  # not granted to the audit role; see docs/authentication.md
            continue
        api_names = session.client(service).meta.method_to_api_mapping
        for operation in operations:
            action = f"{service}:{api_names[operation]}"
            default = f"{prefixes.get(service, service)}:{api_names[operation]}"
            expected.add(renamed.get(action, default))

    policy_file = Path(__file__).parent.parent / "examples" / "iam-policy.json"
    policy = json.loads(policy_file.read_text(encoding="utf-8"))

    assert set(policy["Statement"][0]["Action"]) == expected
