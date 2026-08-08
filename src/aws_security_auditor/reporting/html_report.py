from __future__ import annotations

import base64
from datetime import UTC
from functools import lru_cache
from html import escape
from importlib.resources import files

from aws_security_auditor.models import Finding, ScanReport, Severity
from aws_security_auditor.reporting.regions import region_label


def render_html(report: ScanReport) -> str:
    counts = {s: sum(1 for f in report.findings if f.severity == s) for s in Severity}
    findings = "\n".join(_finding_row(f) for f in report.findings)
    if not findings:
        findings = '<tr><td colspan="7">No findings.</td></tr>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AWS Security Auditor Report</title>
<style>
  :root {{
    --ink: #202a34;
    --muted: #66717c;
    --line: #bac4cc;
    --line-strong: #8996a1;
    --soft: #f3f5f6;
    --accent: #0e7f86;
    --high: #b42318;
    --medium: #a15c00;
    --low: #51606f;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: #fff;
    color: var(--ink);
    font-family: Arial, Helvetica, sans-serif;
    font-size: 16px;
    line-height: 1.45;
  }}
  .page {{
    max-width: 1220px;
    margin: 0 auto;
    padding: 34px 36px 52px;
  }}
  .brand {{
    border-bottom: 3px solid var(--accent);
    padding: 0 0 18px;
    margin-bottom: 26px;
  }}
  .brand img {{
    display: block;
    width: 340px;
    max-width: 100%;
    height: auto;
  }}
  h1 {{
    margin: 0 0 18px;
    font-size: 26px;
    line-height: 1.2;
    font-weight: 700;
  }}
  .section-title {{
    margin: 30px 0 0;
    padding: 9px 12px;
    background: var(--accent);
    color: #fff;
    font-size: 17px;
    line-height: 1.25;
    font-weight: 700;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
  }}
  .meta {{ table-layout: fixed; }}
  .summary, .findings {{ table-layout: fixed; }}
  .meta th, .meta td,
  .summary th, .summary td,
  .findings th, .findings td {{
    border: 1px solid var(--line);
    padding: 10px 11px;
    text-align: left;
    vertical-align: top;
  }}
  .meta th, .summary th, .findings th {{
    background: var(--soft);
    border-color: var(--line-strong);
    font-weight: 700;
  }}
  .meta th {{ width: 180px; }}
  .summary th {{
    font-size: 13px;
    color: #55616c;
  }}
  .summary td {{
    font-size: 18px;
    font-weight: 700;
  }}
  .findings th {{ font-size: 14px; }}
  .findings td {{ font-size: 15px; }}
  .sev-high {{ color: var(--high); font-weight: 700; }}
  .sev-medium {{ color: var(--medium); font-weight: 700; }}
  .sev-low {{ color: var(--low); font-weight: 700; }}
  .mono {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px;
    overflow-wrap: anywhere;
  }}
  @media (max-width: 820px) {{
    body {{ font-size: 15px; }}
    .page {{ padding: 24px 18px 40px; }}
    .brand img {{ width: 300px; }}
    .findings {{ table-layout: auto; }}
    .findings th:nth-child(4), .findings td:nth-child(4) {{ display: none; }}
  }}
</style>
</head>
<body>
<main class="page">
  <header class="brand">
    <img src="{_logo_src()}" alt="aws security auditor">
  </header>

  <h1>Security Audit Report</h1>

  <table class="meta" aria-label="Scan metadata">
    <tbody>
      <tr><th>Scan time</th><td class="mono">{_scan_time(report)}</td></tr>
      <tr><th>AWS account</th><td class="mono">{_escape(report.account_id)}</td></tr>
      <tr><th>Identity</th><td class="mono">{_escape(report.arn)}</td></tr>
      <tr><th>Profile</th><td class="mono">{_escape(report.profile or "-")}</td></tr>
      <tr><th>Assumed role</th><td class="mono">{_escape(report.assumed_role or "-")}</td></tr>
      <tr><th>Regions</th><td class="mono">{_escape(", ".join(report.regions) or "-")}</td></tr>
    </tbody>
  </table>

  <div class="section-title">Scan Summary</div>
  <table class="summary" aria-label="Scan summary">
    <thead>
      <tr>
        <th>Findings</th>
        <th>High</th>
        <th>Medium</th>
        <th>Low</th>
        <th>Checks</th>
        <th>Resources</th>
        <th>Errors</th>
        <th>Suppressed</th>
        <th>Duration</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>{len(report.findings)}</td>
        <td class="sev-high">{counts[Severity.HIGH]}</td>
        <td class="sev-medium">{counts[Severity.MEDIUM]}</td>
        <td class="sev-low">{counts[Severity.LOW]}</td>
        <td>{report.summary.checks_executed}</td>
        <td>{report.summary.resources_inspected}</td>
        <td>{report.summary.errors}</td>
        <td>{report.summary.suppressed}</td>
        <td>{report.summary.duration_seconds}s</td>
      </tr>
    </tbody>
  </table>

  <div class="section-title">Findings</div>
  <table class="findings" aria-label="Security findings">
    <colgroup>
      <col style="width:9%">
      <col style="width:9%">
      <col style="width:13%">
      <col style="width:12%">
      <col style="width:18%">
      <col style="width:18%">
      <col style="width:21%">
    </colgroup>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Service</th>
        <th>Check ID</th>
        <th>Region</th>
        <th>Resource</th>
        <th>Finding</th>
        <th>Recommendation</th>
      </tr>
    </thead>
    <tbody>
      {findings}
    </tbody>
  </table>
</main>
</body>
</html>
"""


def _finding_row(finding: Finding) -> str:
    severity = finding.severity
    return f"""<tr>
        <td class="{_severity_class(severity)}">{_escape(severity.value)}</td>
        <td>{_escape(finding.service)}</td>
        <td class="mono">{_escape(finding.check_id)}</td>
        <td>{_escape(region_label(finding.region))}</td>
        <td class="mono">{_escape(finding.resource_id)}</td>
        <td>{_escape(finding.title)}</td>
        <td>{_escape(finding.recommendation)}</td>
      </tr>"""


def _scan_time(report: ScanReport) -> str:
    return _escape(report.scanned_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"))


def _severity_class(severity: Severity) -> str:
    return f"sev-{severity.value.lower()}"


def _escape(value: object) -> str:
    return escape(str(value), quote=True)


@lru_cache(maxsize=1)
def _logo_src() -> str:
    data = files("aws_security_auditor.reporting").joinpath("assets/logo.png").read_bytes()
    return "data:image/png;base64," + base64.b64encode(data).decode("ascii")
