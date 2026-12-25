from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from aws_security_auditor.checks.eks import scan_eks


class FakeEks:
    def __init__(self, fail_list: bool = False, fail_clusters: set[str] | None = None):
        self.fail_list = fail_list
        self.fail_clusters = fail_clusters or set()
        self.describe_clusters: list[str] = []
        self.describe_nodegroups: list[str] = []
        self.clusters = {
            "unsafe": {
                "arn": "arn:aws:eks:us-east-1:123:cluster/unsafe",
                "resourcesVpcConfig": {
                    "endpointPublicAccess": True,
                    "publicAccessCidrs": ["0.0.0.0/0", "::/0", "203.0.113.0/24"],
                },
                "logging": {"clusterLogging": []},
                "encryptionConfig": [],
            },
            "safe": {
                "arn": "arn:aws:eks:us-east-1:123:cluster/safe",
                "resourcesVpcConfig": {
                    "endpointPublicAccess": False,
                    "publicAccessCidrs": ["0.0.0.0/0"],
                },
                "logging": {
                    "clusterLogging": [{"enabled": True, "types": ["api", "audit"]}]
                },
                "encryptionConfig": [
                    {"resources": ["secrets"], "provider": {"keyArn": "arn:kms"}}
                ],
            },
        }
        self.nodegroups = {
            "unsafe": ["open", "restricted"],
            "safe": ["closed", "restricted"],
        }

    def paginate(self, operation: str, **kwargs: object):
        if self.fail_list:
            raise ClientError({"Error": {"Code": "Denied"}}, operation)
        if operation == "list_clusters":
            return iter([{"clusters": list(self.clusters)}])
        if operation == "list_nodegroups":
            return iter([{"nodegroups": self.nodegroups[str(kwargs["clusterName"])]}])
        raise AssertionError(operation)

    def call(self, operation: str, **kwargs: object):
        if operation == "describe_cluster":
            name = str(kwargs["name"])
            self.describe_clusters.append(name)
            if name in self.fail_clusters:
                raise ClientError({"Error": {"Code": "Denied"}}, operation)
            return {"cluster": self.clusters[name]}
        if operation == "describe_nodegroup":
            name = str(kwargs["nodegroupName"])
            self.describe_nodegroups.append(name)
            if name == "missing":
                raise ClientError({"Error": {"Code": "Denied"}}, operation)
            remote = {
                "open": {"ec2SshKey": "audit-key"},
                "restricted": {
                    "ec2SshKey": "audit-key",
                    "sourceSecurityGroups": ["sg-123"],
                },
                "closed": {},
            }[name]
            return {"nodegroup": {"nodegroupArn": f"arn:nodegroup/{name}", "remoteAccess": remote}}
        raise AssertionError(operation)


def test_eks_cluster_discovery_describe_and_findings() -> None:
    fake = FakeEks()
    fake.clusters = {"unsafe": fake.clusters["unsafe"]}
    result = scan_eks(fake, "us-east-1")  # type: ignore[arg-type]

    assert fake.describe_clusters == ["unsafe"]
    assert fake.describe_nodegroups == ["open", "restricted"]
    assert result.resources == 3
    assert {finding.check_id for finding in result.findings} == {
        "EKS_PUBLIC_API_ENDPOINT",
        "EKS_PUBLIC_ENDPOINT_CIDR_BROAD",
        "EKS_CONTROL_PLANE_LOGGING_DISABLED",
        "EKS_SECRETS_ENCRYPTION_NOT_CONFIGURED",
        "EKS_NODEGROUP_UNRESTRICTED_REMOTE_ACCESS",
    }


def test_eks_safe_configuration_has_no_findings() -> None:
    fake = FakeEks()
    fake.clusters = {"safe": fake.clusters["safe"]}
    result = scan_eks(fake, "us-east-1")  # type: ignore[arg-type]

    assert result.findings == []
    assert result.errors == []


def test_eks_api_errors_continue_through_error_model() -> None:
    fake = FakeEks(fail_clusters={"unsafe"})
    result = scan_eks(fake, "us-east-1")  # type: ignore[arg-type]

    assert result.errors
    assert result.findings == []
    assert fake.describe_clusters == ["unsafe", "safe"]


def test_eks_list_clusters_error_skips_service() -> None:
    result = scan_eks(FakeEks(fail_list=True), "us-east-1")  # type: ignore[arg-type]

    assert result.findings == []
    assert result.errors


def test_eks_nodegroup_remote_access_requires_missing_source_security_groups() -> None:
    fake = FakeEks()
    fake.clusters = {"unsafe": fake.clusters["unsafe"]}
    fake.nodegroups["unsafe"] = ["open", "restricted", "closed"]

    result = scan_eks(fake, "us-east-1")  # type: ignore[arg-type]

    remote_findings = [
        finding
        for finding in result.findings
        if finding.check_id == "EKS_NODEGROUP_UNRESTRICTED_REMOTE_ACCESS"
    ]
    assert len(remote_findings) == 1
    assert remote_findings[0].resource_id == "arn:nodegroup/open"


@pytest.mark.parametrize(
    ("version", "reported"),
    [("1.27", True), ("1.28", False), ("1.9", True), ("1.100", False), (None, True)],
)
def test_eks_secrets_encryption_depends_on_version(version, reported) -> None:
    fake = FakeEks()
    fake.clusters = {"unsafe": {**fake.clusters["unsafe"], "version": version}}

    result = scan_eks(fake, "us-east-1")  # type: ignore[arg-type]

    check_ids = {f.check_id for f in result.findings}
    assert ("EKS_SECRETS_ENCRYPTION_NOT_CONFIGURED" in check_ids) is reported
