from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from aws_security_auditor.checks import s3 as s3_checks
from aws_security_auditor.checks.access_analyzer import scan_access_analyzer
from aws_security_auditor.checks.account import scan_cloudtrail, scan_config
from aws_security_auditor.checks.ecs import scan_ecs
from aws_security_auditor.checks.eks import scan_eks
from aws_security_auditor.checks.lambda_functions import scan_lambda
from aws_security_auditor.checks.network import scan_ecr, scan_elbv2, scan_kms
from aws_security_auditor.checks.rds import scan_rds
from aws_security_auditor.checks.secretsmanager import scan_secretsmanager
from aws_security_auditor.checks.tags import scan_regional_tags
from aws_security_auditor.checks.vpc import scan_vpc


def _denied(operation: str) -> ClientError:
    return ClientError({"Error": {"Code": "AccessDenied"}}, operation)


class SecondPageFails:
    """Returns one page per paginated operation, then raises."""

    def __init__(self, page: dict[str, object], responses: dict[str, object] | None = None):
        self.page = page
        self.responses = responses or {}

    def paginate(self, operation: str, **kwargs: object):
        yield self.page
        raise _denied(operation)

    def call(self, operation: str, **kwargs: object):
        if operation not in self.responses:
            raise _denied(operation)
        return self.responses[operation]


@pytest.mark.parametrize(
    ("scan", "client", "check_id"),
    [
        (
            scan_elbv2,
            SecondPageFails({"LoadBalancers": [{"Scheme": "internet-facing"}]}),
            "ELBV2_INTERNET_FACING",
        ),
        (scan_ecr, SecondPageFails({"repositories": [{}]}), "ECR_SCAN_ON_PUSH_DISABLED"),
        (
            scan_kms,
            SecondPageFails({"Keys": [{"KeyId": "k"}]}, {"get_key_rotation_status": {}}),
            "KMS_KEY_ROTATION_DISABLED",
        ),
        (
            scan_rds,
            SecondPageFails({"DBInstances": [{"PubliclyAccessible": True}]}),
            "RDS_PUBLIC_INSTANCE",
        ),
        (
            scan_secretsmanager,
            SecondPageFails({"SecretList": [{"Name": "s"}]}),
            "SECRETSMANAGER_ROTATION_DISABLED",
        ),
        (
            scan_lambda,
            SecondPageFails(
                {"Functions": [{"FunctionName": "f"}]},
                {"list_function_url_configs": {"FunctionUrlConfigs": [{"AuthType": "NONE"}]}},
            ),
            "LAMBDA_PUBLIC_FUNCTION_URL",
        ),
        (
            scan_eks,
            SecondPageFails({"clusters": ["c"]}, {"describe_cluster": {"cluster": {}}}),
            "EKS_CONTROL_PLANE_LOGGING_DISABLED",
        ),
        (
            scan_cloudtrail,
            SecondPageFails({}, {"describe_trails": {"trailList": [{"Name": "t"}]}}),
            "CLOUDTRAIL_NO_MULTI_REGION_TRAIL",
        ),
    ],
)
def test_findings_survive_a_later_error(scan, client, check_id) -> None:
    result = scan(client, "us-east-1")

    assert check_id in {f.check_id for f in result.findings}
    assert result.errors
    assert result.resources >= 1
    assert result.checks >= 1


def test_ecs_findings_survive_a_later_error() -> None:
    service = {"networkConfiguration": {"awsvpcConfiguration": {"assignPublicIp": "ENABLED"}}}

    class Ecs(SecondPageFails):
        def paginate(self, operation: str, **kwargs: object):
            if operation == "list_services":
                return iter([{"serviceArns": ["svc"]}])
            return super().paginate(operation, **kwargs)

    ecs = Ecs({"clusterArns": ["c"]}, {"describe_services": {"services": [service]}})
    result = scan_ecs(ecs, "us-east-1")  # type: ignore[arg-type]

    assert [f.check_id for f in result.findings] == ["ECS_SERVICE_PUBLIC_IP_ENABLED"]
    assert result.errors


def test_tag_findings_survive_a_later_error() -> None:
    ec2 = SecondPageFails({"Reservations": [{"Instances": [{"InstanceId": "i-1"}]}]})
    result = scan_regional_tags(ec2, ec2, "us-east-1", ("Owner",))  # type: ignore[arg-type]

    assert [f.resource_id for f in result.findings] == ["i-1"]
    assert result.errors


@pytest.mark.parametrize(
    ("scan", "client"),
    [
        (scan_vpc, SecondPageFails({"Vpcs": [{"VpcId": "vpc-1"}]})),
        (scan_access_analyzer, SecondPageFails({"analyzers": [{"type": "ACCOUNT"}]})),
        (
            scan_config,
            SecondPageFails(
                {}, {"describe_configuration_recorders": {"ConfigurationRecorders": [{}]}}
            ),
        ),
    ],
)
def test_incomplete_data_keeps_counts_without_guessing_findings(scan, client) -> None:
    result = scan(client, "us-east-1")

    assert result.findings == []
    assert len(result.errors) == 1
    assert (result.resources, result.checks) == (1, 1)


def test_s3_bucket_findings_survive_a_later_error(monkeypatch) -> None:
    class S3:
        def call(self, operation: str, **kwargs: object) -> dict[str, object]:
            if operation == "list_buckets":
                return {"Buckets": [{"Name": "bucket"}]}
            if operation == "get_bucket_acl":
                return {"Grants": [{"Grantee": {"URI": "http://acs/groups/global/AllUsers"}}]}
            if operation == "get_bucket_versioning":
                raise _denied(operation)
            return {}

    monkeypatch.setattr(s3_checks, "client", lambda *_args: S3())
    result = s3_checks.scan_s3(object(), S3(), "123")  # type: ignore[arg-type]

    assert "S3_PUBLIC_ACL" in {f.check_id for f in result.findings}
    assert len(result.errors) == 1
