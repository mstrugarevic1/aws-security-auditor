from __future__ import annotations

from datetime import UTC, datetime

from botocore.exceptions import ClientError

from aws_security_auditor.checks.ec2 import scan_ec2


class FakeEc2:
    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        if operation == "get_ebs_encryption_by_default":
            return {"EbsEncryptionByDefault": False}
        if operation == "describe_addresses":
            return {"Addresses": [{"AllocationId": "eipalloc-1"}]}
        if operation == "describe_snapshot_attribute":
            return {"CreateVolumePermissions": [{"Group": "all"}]}
        raise AssertionError(operation)

    def paginate(self, operation: str, **kwargs: object):
        old_snapshot = {
            "SnapshotId": "snap-1",
            "StartTime": datetime.now(UTC),
        }
        pages = {
            "describe_security_groups": [
                {
                    "SecurityGroups": [
                        {
                            "GroupId": "sg-1",
                            "GroupName": "default",
                            "IpPermissions": [
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 22,
                                    "ToPort": 22,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                },
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 3389,
                                    "ToPort": 3389,
                                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                                },
                            ],
                        },
                        {
                            "GroupId": "sg-2",
                            "GroupName": "app",
                            "IpPermissions": [
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 22,
                                    "ToPort": 22,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                },
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 3389,
                                    "ToPort": 3389,
                                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                                },
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 80,
                                    "ToPort": 80,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                },
                                {
                                    "IpProtocol": "tcp",
                                    "FromPort": 443,
                                    "ToPort": 443,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                },
                            ],
                        },
                    ]
                }
            ],
            "describe_volumes": [
                {
                    "Volumes": [
                        {
                            "VolumeId": "vol-1",
                            "State": "available",
                            "Encrypted": False,
                            "Size": 8,
                            "CreateTime": datetime.now(UTC),
                        }
                    ]
                }
            ],
            "describe_network_interfaces": [
                {
                    "NetworkInterfaces": [
                        {"Groups": [{"GroupId": "sg-1"}]},
                    ]
                }
            ],
            "describe_instances": [
                {
                    "Reservations": [
                        {
                            "Instances": [
                                {
                                    "InstanceId": "i-1",
                                    "PublicIpAddress": "203.0.113.10",
                                    "SecurityGroups": [{"GroupId": "sg-2"}],
                                    "MetadataOptions": {
                                        "HttpEndpoint": "enabled",
                                        "HttpTokens": "required",
                                    },
                                }
                            ]
                        }
                    ]
                }
            ],
            "describe_snapshots": [{"Snapshots": [old_snapshot]}],
            "describe_images": [{"Images": [{"ImageId": "ami-1", "Public": True}]}],
        }
        return iter(pages[operation])


def test_ec2_findings() -> None:
    result = scan_ec2(FakeEc2(), "us-east-1", "123", 90)  # type: ignore[arg-type]
    check_ids = {f.check_id for f in result.findings}
    assert {
        "EC2_SG_OPEN_SSH",
        "EC2_SG_OPEN_RDP",
        "EC2_SG_OPEN_HTTP",
        "EC2_SG_OPEN_HTTPS",
        "EC2_UNUSED_EIP",
        "EC2_UNUSED_SECURITY_GROUP",
        "EC2_PUBLIC_INSTANCE_EXPOSURE",
        "EBS_UNATTACHED_VOLUME",
        "EBS_UNENCRYPTED_VOLUME",
        "EBS_DEFAULT_ENCRYPTION_DISABLED",
        "EBS_PUBLIC_SNAPSHOT",
        "EC2_PUBLIC_AMI",
        "EC2_DEFAULT_SG_PUBLIC_INGRESS",
    } <= check_ids


class FakeEc2EbsFailure(FakeEc2):
    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        if operation == "get_ebs_encryption_by_default":
            raise ClientError(
                {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
                operation,
            )
        return super().call(operation, **kwargs)


def test_ec2_continues_security_group_scan_after_ebs_error() -> None:
    result = scan_ec2(FakeEc2EbsFailure(), "us-east-1", "123", 90)  # type: ignore[arg-type]
    check_ids = {f.check_id for f in result.findings}

    assert "EC2_SG_OPEN_SSH" in check_ids
    assert result.errors


class FakeEc2Imds(FakeEc2):
    def __init__(self, instances: list[dict[str, object]]):
        self.instances = instances

    def paginate(self, operation: str, **kwargs: object):
        if operation == "describe_instances":
            return iter(
                [
                    {"Reservations": [{"Instances": self.instances[:1]}]},
                    {"Reservations": [{"Instances": self.instances[1:]}]},
                ]
            )
        if operation == "describe_security_groups":
            return iter([{"SecurityGroups": []}])
        return super().paginate(operation, **kwargs)


def test_ec2_imdsv2_not_required() -> None:
    result = scan_ec2(  # type: ignore[arg-type]
        FakeEc2Imds(
            [
                {
                    "InstanceId": "i-optional",
                    "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "optional"},
                },
                {
                    "InstanceId": "i-required",
                    "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "required"},
                },
                {
                    "InstanceId": "i-disabled",
                    "MetadataOptions": {"HttpEndpoint": "disabled", "HttpTokens": "optional"},
                },
                {"InstanceId": "i-missing"},
                {
                    "InstanceId": "i-terminated",
                    "State": {"Name": "terminated"},
                    "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "optional"},
                },
            ]
        ),
        "us-east-1",
        "123",
        90,
    )

    imds = [f.resource_id for f in result.findings if f.check_id == "EC2_IMDSV2_NOT_REQUIRED"]
    assert imds == ["i-optional", "i-missing"]


def test_ec2_unreadable_snapshot_permission_is_an_error() -> None:
    class Ec2(FakeEc2):
        def paginate(self, operation: str, **kwargs: object):
            if operation == "describe_snapshots":
                return iter([{"Snapshots": [{"SnapshotId": "denied"}, {"SnapshotId": "snap-1"}]}])
            return super().paginate(operation, **kwargs)

        def call(self, operation: str, **kwargs: object) -> dict[str, object]:
            if kwargs.get("SnapshotId") == "denied":
                raise ClientError({"Error": {"Code": "UnauthorizedOperation"}}, operation)
            return super().call(operation, **kwargs)

    result = scan_ec2(Ec2(), "us-east-1", "123", 90)  # type: ignore[arg-type]

    public = [f.resource_id for f in result.findings if f.check_id == "EBS_PUBLIC_SNAPSHOT"]
    assert public == ["snap-1"]
    assert len(result.errors) == 1
    assert "denied" in result.errors[0].message
