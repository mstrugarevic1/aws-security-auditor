from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import boto3
import botocore.session
from botocore.credentials import ReadOnlyCredentials

from aws_security_auditor.config import AWS_CONFIG, ScanConfig
from aws_security_auditor.readonly_client import ReadOnlyAwsClient


def build_session(config: ScanConfig) -> boto3.Session:
    session = boto3.Session(profile_name=config.profile) if config.profile else boto3.Session()
    if not config.role_arn:
        return session

    sts = ReadOnlyAwsClient("sts", session.client("sts", config=AWS_CONFIG))
    params: dict[str, Any] = {
        "RoleArn": config.role_arn,
        "RoleSessionName": "aws-security-auditor",
    }
    if config.external_id:
        params["ExternalId"] = config.external_id
    creds = sts.call("assume_role", **params)["Credentials"]
    frozen = ReadOnlyCredentials(
        creds["AccessKeyId"],
        creds["SecretAccessKey"],
        creds["SessionToken"],
    )
    return boto3.Session(
        aws_access_key_id=frozen.access_key,
        aws_secret_access_key=frozen.secret_key,
        aws_session_token=frozen.token,
    )


def clone_session(session: boto3.Session, config: ScanConfig) -> boto3.Session:
    """Return a new Session that reuses the credentials already resolved by session."""
    credentials = session.get_credentials()
    core = botocore.session.get_session()
    # Sharing the credentials object avoids another AssumeRole; its refresh is lock-protected.
    core.register_component(
        "credential_provider", SimpleNamespace(load_credentials=lambda: credentials)
    )
    profile = None if config.role_arn else config.profile
    return boto3.Session(botocore_session=core, profile_name=profile)


def client(session: boto3.Session, service: str, region: str | None = None) -> ReadOnlyAwsClient:
    return ReadOnlyAwsClient(
        service, session.client(service, region_name=region, config=AWS_CONFIG)
    )
