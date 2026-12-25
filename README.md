# aws-security-auditor

<p align="center">
  <img src="docs/assets/logo3.png" alt="AWS Security Auditor logo" width="320">
</p>

<p align="center">
  <a href="https://github.com/mstrugarevic1/aws-security-auditor/actions/workflows/test.yml"><img alt="Tests" src="https://github.com/mstrugarevic1/aws-security-auditor/actions/workflows/test.yml/badge.svg"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="pytest" src="https://img.shields.io/badge/tests-pytest-green">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="AI assisted with Codex" src="https://img.shields.io/badge/AI_assisted-Codex-111827">
</p>

`aws-security-auditor` is a small Python CLI that scans an AWS account for common security, cost,
and governance issues. It is read-only: every AWS call must be on an explicit operation allowlist,
and there is no remediation mode. Use it for a quick point-in-time snapshot, not as a replacement
for Security Hub, AWS Config, or Prowler.

<p align="center">
  <img src="docs/assets/terminal-scan-output.png" alt="AWS Security Auditor scan output">
</p>

Results can also be saved as a self-contained HTML report, JSON, Markdown, or CSV.

## Install

Requires Python 3.11+. Replace `X.Y.Z` with a version from the
[Releases page](https://github.com/mstrugarevic1/aws-security-auditor/releases):

```bash
pipx install https://github.com/mstrugarevic1/aws-security-auditor/releases/download/vX.Y.Z/aws_security_auditor-X.Y.Z-py3-none-any.whl
```

## Quick start

```bash
aws-security-auditor scan --profile audit
aws-security-auditor scan --profile audit --regions eu-central-1,eu-west-1 --services ec2,s3,iam
aws-security-auditor scan --profile audit --output html --output-file report.html
aws-security-auditor scan --profile audit --fail-on HIGH
```

By default the scan covers all enabled regions and prints `HIGH`, `MEDIUM`, and `LOW` findings as a
table.

## Documentation

- [Installation](docs/installation.md): `pipx`, `pip`, upgrade, and source install.
- [Usage](docs/usage.md): options, services, exit codes, and Slack notifications.
- [Authentication](docs/authentication.md): profiles, AssumeRole, and the IAM policy.
- [Configuration](docs/configuration.md): TOML defaults, required tags, and suppressions.
- [Checks](docs/checks.md): implemented checks, severities, and limitations.
- [Development](docs/development.md): local setup and test commands.
- [Releasing](docs/releasing.md): release steps.
- [Changelog](CHANGELOG.md): release history.
- [Roadmap](ROADMAP.md): planned and proposed improvements.

## License

MIT. See [LICENSE](LICENSE).
