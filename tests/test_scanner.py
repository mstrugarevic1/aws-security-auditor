from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import boto3
import pytest

from aws_security_auditor import auth
from aws_security_auditor.checks.base import CheckResult
from aws_security_auditor.config import ScanConfig, Suppression
from aws_security_auditor.models import Finding, Severity
from aws_security_auditor.scanner import run_scan


@pytest.fixture(autouse=True)
def _fake_region_sessions(monkeypatch) -> None:
    monkeypatch.setattr("aws_security_auditor.scanner.clone_session", lambda *_args: object())


def test_scanning_continues_after_one_regional_error(monkeypatch) -> None:
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.discover_regions", lambda *_args: (["a", "b"], [])
    )
    monkeypatch.setattr("aws_security_auditor.scanner.scan_s3", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_iam", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_vpc", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_lambda", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_ecs", lambda *_args: CheckResult())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_secretsmanager", lambda *_args: CheckResult()
    )

    def fake_region(
        session: object, region: str, account_id: str, config: ScanConfig
    ) -> CheckResult:
        if region == "a":
            raise RuntimeError("boom")
        return CheckResult()

    monkeypatch.setattr("aws_security_auditor.scanner._scan_region", fake_region)
    report = run_scan(ScanConfig(max_workers=1))
    assert report.summary.scanned_regions == 2
    assert report.summary.errors == 1
    assert report.scanned_at.tzinfo is UTC


def test_severity_filter_is_minimum_threshold(monkeypatch) -> None:
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr("aws_security_auditor.scanner.discover_regions", lambda *_args: (["a"], []))
    monkeypatch.setattr("aws_security_auditor.scanner.scan_s3", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_iam", lambda *_args: CheckResult())
    monkeypatch.setattr(
        "aws_security_auditor.scanner._scan_region",
        lambda *_args: CheckResult(
            findings=[
                Finding(Severity.HIGH, "H", "EC2", "a", "h", "High", "", ""),
                Finding(Severity.MEDIUM, "M", "EC2", "a", "m", "Medium", "", ""),
                Finding(Severity.LOW, "L", "EC2", "a", "l", "Low", "", ""),
            ]
        ),
    )

    report = run_scan(ScanConfig(severity="MEDIUM", max_workers=1))

    assert {f.check_id for f in report.findings} == {"H", "M"}


def test_exclude_regions_filters_discovered_regions(monkeypatch) -> None:
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.discover_regions",
        lambda *_args: (["eu-central-1", "us-east-1"], []),
    )
    monkeypatch.setattr("aws_security_auditor.scanner.scan_s3", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_iam", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_vpc", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_lambda", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_ecs", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_eks", lambda *_args: CheckResult())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_secretsmanager", lambda *_args: CheckResult()
    )
    monkeypatch.setattr("aws_security_auditor.scanner._scan_region", lambda *_args: CheckResult())

    report = run_scan(ScanConfig(exclude_regions=("us-east-1",), max_workers=1))

    assert report.regions == ["eu-central-1"]


def test_services_filter_runs_selected_checks(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr("aws_security_auditor.scanner.discover_regions", lambda *_args: (["a"], []))
    monkeypatch.setattr("aws_security_auditor.scanner.scan_s3", lambda *_args: calls.append("s3"))
    monkeypatch.setattr("aws_security_auditor.scanner.scan_iam", lambda *_args: calls.append("iam"))

    def fake_ec2(*_args: object) -> CheckResult:
        calls.append("ec2")
        return CheckResult()

    monkeypatch.setattr("aws_security_auditor.scanner.scan_ec2", fake_ec2)
    report = run_scan(ScanConfig(services=("ec2",), max_workers=1))

    assert report.regions == ["a"]
    assert calls == ["ec2"]


def test_default_scan_skips_account_baseline_checks(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr("aws_security_auditor.scanner.discover_regions", lambda *_args: (["a"], []))
    monkeypatch.setattr("aws_security_auditor.scanner.scan_s3", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_iam", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_ec2", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_elbv2", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_ecr", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_kms", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_rds", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_vpc", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_lambda", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_ecs", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_eks", lambda *_args: CheckResult())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_secretsmanager", lambda *_args: CheckResult()
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_regional_tags", lambda *_args: CheckResult()
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_cloudtrail",
        lambda *_args: calls.append("cloudtrail") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_config",
        lambda *_args: calls.append("config") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_guardduty",
        lambda *_args: calls.append("guardduty") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_securityhub",
        lambda *_args: calls.append("securityhub") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_access_analyzer",
        lambda *_args: calls.append("accessanalyzer") or CheckResult(),
    )

    run_scan(ScanConfig(max_workers=1))

    assert calls == []


def test_default_scan_runs_new_default_services(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr("aws_security_auditor.scanner.discover_regions", lambda *_args: (["a"], []))
    for name in (
        "scan_s3",
        "scan_iam",
        "scan_ec2",
        "scan_elbv2",
        "scan_ecr",
        "scan_kms",
        "scan_rds",
        "scan_regional_tags",
    ):
        monkeypatch.setattr(f"aws_security_auditor.scanner.{name}", lambda *_args: CheckResult())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_vpc",
        lambda *_args: calls.append("vpc") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_lambda",
        lambda *_args: calls.append("lambda") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_ecs",
        lambda *_args: calls.append("ecs") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_eks",
        lambda *_args: calls.append("eks") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_secretsmanager",
        lambda *_args: calls.append("secretsmanager") or CheckResult(),
    )

    run_scan(ScanConfig(max_workers=1))

    assert calls == ["vpc", "lambda", "ecs", "eks", "secretsmanager"]


def test_baseline_checks_run_when_explicitly_selected(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr("aws_security_auditor.scanner.discover_regions", lambda *_args: (["a"], []))
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_cloudtrail",
        lambda *_args: calls.append("cloudtrail") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_config",
        lambda *_args: calls.append("config") or CheckResult(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.scan_access_analyzer",
        lambda *_args: calls.append("accessanalyzer") or CheckResult(),
    )

    run_scan(ScanConfig(services=("cloudtrail", "config", "accessanalyzer"), max_workers=1))

    assert calls == ["cloudtrail", "accessanalyzer", "config"]


def test_suppression_applies_before_severity_filter(monkeypatch) -> None:
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "123", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr("aws_security_auditor.scanner.discover_regions", lambda *_args: (["a"], []))
    monkeypatch.setattr("aws_security_auditor.scanner.scan_s3", lambda *_args: CheckResult())
    monkeypatch.setattr("aws_security_auditor.scanner.scan_iam", lambda *_args: CheckResult())
    monkeypatch.setattr(
        "aws_security_auditor.scanner._scan_region",
        lambda *_args: CheckResult(
            findings=[
                Finding(Severity.HIGH, "H", "EC2", "a", "r", "High", "", ""),
                Finding(Severity.MEDIUM, "M", "EC2", "a", "m", "Medium", "", ""),
            ]
        ),
    )

    report = run_scan(
        ScanConfig(
            severity="HIGH",
            suppressions=(
                Suppression(
                    "H",
                    "r",
                    "accepted",
                    datetime.now(UTC).date() + timedelta(days=1),
                ),
            ),
            max_workers=1,
        )
    )

    assert report.findings == []
    assert report.summary.suppressed == 1
    assert report.suppressed_findings[0].finding.check_id == "H"


def test_verbose_skipped_regions_are_not_errors(monkeypatch, caplog) -> None:
    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type(
            "C", (), {"call": lambda self, op, **kw: {"Account": "1", "Arn": "arn"}}
        )(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.discover_regions", lambda *_args: (["a"], ["me-south-1"])
    )
    monkeypatch.setattr("aws_security_auditor.scanner._scan_region", lambda *_args: CheckResult())

    with caplog.at_level("INFO"):
        report = run_scan(ScanConfig(services=("ec2",), verbose=True, max_workers=1))

    assert report.errors == []
    assert "me-south-1" in caplog.text


def test_each_region_gets_its_own_session_created_in_main_thread(monkeypatch) -> None:
    created: list[object] = []
    used: list[object] = []

    def fake_clone(*_args: object) -> object:
        assert threading.current_thread() is threading.main_thread()
        created.append(object())
        return created[-1]

    monkeypatch.setattr("aws_security_auditor.scanner.build_session", lambda config: object())
    monkeypatch.setattr("aws_security_auditor.scanner.clone_session", fake_clone)
    monkeypatch.setattr(
        "aws_security_auditor.scanner.client",
        lambda *_args: type("C", (), {"call": lambda self, op, **kw: {}})(),
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner.discover_regions", lambda *_args: (["a", "b", "c"], [])
    )
    monkeypatch.setattr(
        "aws_security_auditor.scanner._scan_region",
        lambda session, *_args: used.append(session) or CheckResult(),
    )

    run_scan(ScanConfig(services=("ec2",)))

    assert len(created) == 3
    assert {id(s) for s in used} == {id(s) for s in created}


def test_cloned_sessions_reuse_one_assumed_role(monkeypatch) -> None:
    calls: list[str] = []

    class Sts:
        def assume_role(self, **kwargs: object) -> dict[str, object]:
            calls.append(str(kwargs["RoleArn"]))
            return {
                "Credentials": {
                    "AccessKeyId": "test-id",
                    "SecretAccessKey": "test-value",
                    "SessionToken": "test-session",
                }
            }

    monkeypatch.setattr(boto3.Session, "client", lambda *_args, **_kwargs: Sts())
    config = ScanConfig(role_arn="arn:aws:iam::123456789012:role/audit")

    base = auth.build_session(config)
    clones = [auth.clone_session(base, config) for _ in range(2)]

    assert len(calls) == 1
    assert clones[0] is not clones[1]
    assert clones[0]._session is not clones[1]._session
    assert all(c.get_credentials() is base.get_credentials() for c in clones)


def test_cloned_session_keeps_profile(monkeypatch, tmp_path) -> None:
    aws_config = tmp_path / "config"
    aws_config.write_text(
        "[profile audit]\naws_access_key_id = test-id\naws_secret_access_key = test-value\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(aws_config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    config = ScanConfig(profile="audit")

    base = auth.build_session(config)
    clone = auth.clone_session(base, config)

    assert clone.profile_name == "audit"
    assert clone.get_credentials() is base.get_credentials()
    assert auth.client(clone, "ec2", "eu-west-1")
