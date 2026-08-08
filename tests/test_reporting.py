from __future__ import annotations

from datetime import UTC, date, datetime

from aws_security_auditor.models import (
    Finding,
    ScanReport,
    ScanSummary,
    Severity,
    SuppressedFinding,
    sort_findings,
)
from aws_security_auditor.reporting.console import render_console
from aws_security_auditor.reporting.csv_report import render_csv
from aws_security_auditor.reporting.html_report import render_html
from aws_security_auditor.reporting.json_report import render_json
from aws_security_auditor.reporting.markdown import render_markdown


def _report() -> ScanReport:
    return ScanReport(
        "123",
        "arn",
        None,
        None,
        ["us-east-1"],
        [
            Finding(Severity.LOW, "L", "EC2", "us-east-1", "i-1", "Low", "", ""),
            Finding(Severity.HIGH, "H", "EC2", "us-east-1", "i-2", "High", "", ""),
        ],
        [],
        ScanSummary(1, 1, 2, 0, 0.1),
    )


def test_severity_sorting() -> None:
    assert [f.severity for f in sort_findings(_report().findings)] == [Severity.HIGH, Severity.LOW]


def test_json_output_has_no_ansi() -> None:
    assert "\x1b[" not in render_json(_report())
    assert "scanned_at" not in render_json(_report())


def test_markdown_output() -> None:
    text = render_markdown(_report())
    assert "| Severity | Region | Service | Resource | Finding |" in text
    assert "us-east-1 (US East (N. Virginia))" in text
    assert "## Summary" in text


def test_csv_output() -> None:
    text = render_csv(_report())
    assert "severity,region,service,resource_id,check_id,title,description,recommendation" in text
    assert "HIGH,us-east-1,EC2,i-2,H,High,," in text
    assert "scanned_at" not in text


def test_html_output_contains_metadata_summary_and_findings() -> None:
    report = ScanReport(
        "123",
        "arn",
        "audit",
        "arn:role",
        ["us-east-1"],
        [Finding(Severity.HIGH, "H", "EC2", "us-east-1", "i-2", "High", "", "Fix it")],
        [],
        ScanSummary(1, 5, 2, 0, 0.1, suppressed=1),
        scanned_at=datetime(2026, 8, 8, 12, 34, 56, tzinfo=UTC),
    )

    text = render_html(report)

    assert text.startswith("<!doctype html>")
    assert 'src="data:image/png;base64,' in text
    assert "2026-08-08 12:34:56 UTC" in text
    assert "<div class=\"section-title\">Scan Summary</div>" in text
    assert "<div class=\"section-title\">Findings</div>" in text
    assert "<th>Findings</th>" in text
    assert "<th>Recommendation</th>" in text
    assert "Fix it" in text
    assert "<script" not in text.lower()


def test_html_output_escapes_dynamic_values() -> None:
    report = ScanReport(
        "123<script>",
        "arn&bad",
        "audit>",
        None,
        ["us-east-1"],
        [
            Finding(
                Severity.HIGH,
                "H<script>",
                "EC2",
                "us-east-1",
                "i-<1>",
                "High <risk>",
                "",
                "Use A & B",
            )
        ],
        [],
        ScanSummary(1, 1, 1, 0, 0.1),
        scanned_at=datetime(2026, 8, 8, 12, 34, 56, tzinfo=UTC),
    )

    text = render_html(report)

    assert "123&lt;script&gt;" in text
    assert "arn&amp;bad" in text
    assert "H&lt;script&gt;" in text
    assert "i-&lt;1&gt;" in text
    assert "High &lt;risk&gt;" in text
    assert "Use A &amp; B" in text
    assert "123<script>" not in text


def test_suppressed_findings_in_json_and_markdown_but_not_csv() -> None:
    finding = Finding(Severity.HIGH, "H", "EC2", "us-east-1", "i-2", "High", "", "")
    report = ScanReport(
        "123",
        "arn",
        None,
        None,
        ["us-east-1"],
        [],
        [],
        ScanSummary(1, 1, 2, 0, 0.1, suppressed=1),
        [SuppressedFinding(finding, "accepted", date(2099, 1, 1))],
    )

    assert "suppressed_findings" in render_json(report)
    assert "## Suppressed findings" in render_markdown(report)
    assert "accepted" not in render_csv(report)


def test_console_output_keeps_full_identifiers_without_emoji_substitution(capsys) -> None:
    report = ScanReport(
        "123",
        "arn",
        None,
        None,
        ["us-east-1"],
        [
            Finding(
                Severity.HIGH,
                "LAMBDA_PUBLIC_FUNCTION_URL",
                "Lambda",
                "us-east-1",
                "arn:aws:lambda:us-east-1:123:function:hello",
                "Public URL",
                "",
                "",
            ),
            Finding(
                Severity.MEDIUM,
                "SECRETSMANAGER_ROTATION_DISABLED",
                "SecretsManager",
                "us-east-1",
                "arn:aws:secretsmanager:us-east-1:123:secret:test-o0bXO6",
                "Rotation disabled",
                "",
                "",
            ),
            Finding(
                Severity.MEDIUM,
                "ELBV2_INTERNET_FACING",
                "ELBv2",
                "us-east-1",
                "arn:aws:elasticloadbalancing:us-east-1:123:loadbalancer/app/test/abc",
                "Internet-facing load balancer",
                "",
                "",
            ),
        ],
        [],
        ScanSummary(1, 1, 3, 0, 0.1),
    )

    render_console(report, no_color=True)
    text = capsys.readouterr().out

    assert "arn:aws:lambda" in text
    assert "ion:hello" in text
    assert "arn:aws:secretsma" in text
    assert "23:secret:test-o0" in text
    assert "bXO6" in text
    assert "㊙" not in text
    assert "arn:aws:elasticlo" in text
    assert "ncer/app/test/abc" in text
    assert "us-east-1 (US East" not in text
    assert "SecretsManager" in text
