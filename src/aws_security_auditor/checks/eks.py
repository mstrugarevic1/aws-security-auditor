from __future__ import annotations

from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from aws_security_auditor.checks.base import CheckResult
from aws_security_auditor.models import Finding, ScanError, Severity
from aws_security_auditor.readonly_client import ReadOnlyAwsClient

BROAD_CIDRS = {"0.0.0.0/0", "::/0"}


def scan_eks(eks: ReadOnlyAwsClient, region: str) -> CheckResult:
    result = CheckResult(checks=5)
    try:
        for page in eks.paginate("list_clusters"):
            for cluster_name in page.get("clusters", []):
                _scan_cluster(eks, region, str(cluster_name), result)
    except (ClientError, BotoCoreError, KeyError, TypeError) as exc:
        result.errors.append(ScanError("EKS", region, f"EKS scan skipped: {exc}"))
    return result


def _scan_cluster(
    eks: ReadOnlyAwsClient, region: str, cluster_name: str, result: CheckResult
) -> None:
    try:
        cluster = eks.call("describe_cluster", name=cluster_name).get("cluster", {})
    except (ClientError, BotoCoreError, KeyError, TypeError) as exc:
        result.errors.append(ScanError("EKS", region, f"EKS cluster skipped: {exc}"))
        return
    result.resources += 1
    result.findings.extend(_cluster_findings(cluster, cluster_name, region))
    _scan_nodegroups(eks, region, cluster_name, result)


def _cluster_findings(cluster: dict[str, Any], cluster_name: str, region: str) -> list[Finding]:
    findings: list[Finding] = []
    resource_id = str(cluster.get("arn") or cluster.get("name") or cluster_name)
    vpc_config = cluster.get("resourcesVpcConfig", {})
    public_endpoint = vpc_config.get("endpointPublicAccess") is True
    if public_endpoint:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "EKS_PUBLIC_API_ENDPOINT",
                "EKS",
                region,
                resource_id,
                "EKS cluster API endpoint is public",
                f"Cluster {cluster_name} has endpointPublicAccess enabled.",
                "Restrict public endpoint access or use private endpoint access where practical.",
            )
        )
    broad_cidrs = sorted(set(vpc_config.get("publicAccessCidrs", [])) & BROAD_CIDRS)
    if public_endpoint and broad_cidrs:
        findings.append(
            Finding(
                Severity.HIGH,
                "EKS_PUBLIC_ENDPOINT_CIDR_BROAD",
                "EKS",
                region,
                resource_id,
                "EKS public API endpoint allows broad CIDRs",
                f"Cluster {cluster_name} publicAccessCidrs includes {', '.join(broad_cidrs)}.",
                "Restrict public endpoint CIDRs to trusted networks.",
            )
        )
    enabled_logs = [
        log_type
        for item in cluster.get("logging", {}).get("clusterLogging", [])
        if item.get("enabled") is True
        for log_type in item.get("types", [])
    ]
    if not enabled_logs:
        findings.append(
            Finding(
                Severity.MEDIUM,
                "EKS_CONTROL_PLANE_LOGGING_DISABLED",
                "EKS",
                region,
                resource_id,
                "EKS control-plane logging is disabled",
                f"Cluster {cluster_name} has no enabled control-plane log types.",
                "Enable EKS control-plane logs required for audit and troubleshooting.",
            )
        )
    if not _encrypts_secrets_by_default(cluster.get("version")) and not any(
        "secrets" in config.get("resources", []) and config.get("provider", {}).get("keyArn")
        for config in cluster.get("encryptionConfig", [])
    ):
        findings.append(
            Finding(
                Severity.MEDIUM,
                "EKS_SECRETS_ENCRYPTION_NOT_CONFIGURED",
                "EKS",
                region,
                resource_id,
                "EKS secrets encryption is not configured",
                f"Cluster {cluster_name} does not configure KMS envelope encryption for secrets.",
                "Configure EKS secrets encryption with an approved KMS key.",
            )
        )
    return findings


def _encrypts_secrets_by_default(version: object) -> bool:
    try:
        major, minor = str(version).split(".")[:2]
        return (int(major), int(minor)) >= (1, 28)
    except ValueError:
        return False


def _scan_nodegroups(
    eks: ReadOnlyAwsClient, region: str, cluster_name: str, result: CheckResult
) -> None:
    try:
        for page in eks.paginate("list_nodegroups", clusterName=cluster_name):
            for nodegroup_name in page.get("nodegroups", []):
                try:
                    nodegroup = eks.call(
                        "describe_nodegroup",
                        clusterName=cluster_name,
                        nodegroupName=nodegroup_name,
                    ).get("nodegroup", {})
                except (ClientError, BotoCoreError, KeyError, TypeError) as exc:
                    result.errors.append(
                        ScanError("EKS", region, f"EKS node group skipped: {exc}")
                    )
                    continue
                result.resources += 1
                result.findings.extend(
                    _nodegroup_findings(nodegroup, cluster_name, str(nodegroup_name), region)
                )
    except (ClientError, BotoCoreError, KeyError, TypeError) as exc:
        result.errors.append(ScanError("EKS", region, f"EKS node group scan skipped: {exc}"))


def _nodegroup_findings(
    nodegroup: dict[str, Any], cluster_name: str, nodegroup_name: str, region: str
) -> list[Finding]:
    remote_access = nodegroup.get("remoteAccess", {})
    if not remote_access.get("ec2SshKey") or remote_access.get("sourceSecurityGroups"):
        return []
    resource_id = str(
        nodegroup.get("nodegroupArn") or nodegroup.get("nodegroupName") or nodegroup_name
    )
    return [
        Finding(
            Severity.HIGH,
            "EKS_NODEGROUP_UNRESTRICTED_REMOTE_ACCESS",
            "EKS",
            region,
            resource_id,
            "EKS managed node group SSH access is not source restricted",
            f"Cluster {cluster_name} node group {nodegroup_name} enables SSH remote access "
            "without source security groups.",
            "Restrict node group SSH access with source security groups or disable remote access.",
        )
    ]
