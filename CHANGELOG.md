# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-25

### Changed
- **Breaking:** `--fail-on` now exits with code `2` when the scan has errors and no findings meet
  the threshold; it used to exit `0`. If a CI job starts failing with code `2`, grant the audit
  role the missing permissions using `examples/iam-policy.json`.
- `S3_PUBLIC_ACCESS_BLOCK_DISABLED` now evaluates account and bucket settings together. It is
  reported only when at least one of the four settings is off at both levels.
- `S3_PUBLIC_POLICY` now relies only on the public status that S3 reports for the bucket policy.
  Policies with `Principal: "*"` that S3 does not consider public are no longer reported.
- `EKS_SECRETS_ENCRYPTION_NOT_CONFIGURED` is no longer reported for Kubernetes 1.28 and later,
  where EKS encrypts secrets by default.
- With `--verbose`, regions that are not opted in are logged instead of being listed as scan
  errors.
- The README is shorter, with installation, development, and limitations moved to `docs/`. The
  README and HTML report use an updated logo.

### Added
- Least-privilege IAM policy for the audit role in `examples/iam-policy.json`. It includes
  `guardduty:GetDetector`, which the GuardDuty check now needs.

### Fixed
- A failed AWS call no longer discards findings already collected for that service. IAM users, IAM
  checks, and KMS keys are checked independently, so one failure does not stop the others.
- Denied access to S3 bucket settings or EBS snapshot permissions was treated as "not public" or
  "encrypted". It is now reported as a scan error, and the remaining checks for that resource run.
- Scans that include S3 no longer crash when the account-level Public Access Block is fully
  enabled.
- `GUARDDUTY_DISABLED` is now reported when detectors exist but none is enabled.
- Regional scans no longer share one AWS session between worker threads. With `--role-arn`, the
  role is still assumed only once.
- Invalid `--output`, `--severity`, `--fail-on`, and `--notify-on` values, a missing `--config`
  file, and invalid TOML now give a clear error with exit code `2` before the scan starts. Option
  values are case-insensitive.
- Example reports match the current output format, and example suppressions are no longer expired.

### Security
- Updated the pinned `urllib3` in `requirements-dev.lock` to 2.8.1, which fixes PYSEC-2026-4175,
  PYSEC-2026-4176, and PYSEC-2026-4177.

## [0.3.1] - 2026-08-09

### Fixed
- `--output html --output-file report.html` now writes the HTML report to the
  file without dumping the full self-contained HTML document to stdout.

## [0.3.0] - 2026-08-08

### Added
- HTML report output with `--output html` and `--output-file report.html`.
- EKS security findings for public API endpoints, broad endpoint CIDRs,
  control-plane logging, secrets encryption, and unsafe managed node group
  remote access.

## [0.2.0] - 2026-07-16

### Added
- `--version`, `list-checks`, and `list-services` CLI commands.
- Config-file defaults for regions, excluded regions, services, output format, severity, fail threshold, age thresholds, and worker count.
- Documented CLI exit codes.

### Fixed
- `--output table --output-file` now writes table text instead of Markdown.
- Operational setup errors now exit with code `2`.

## [0.1.0] - 2026-07-15

Initial release. Read-only AWS security scanner covering common security, cost,
and governance issues.

### Added
- Service checks: IAM, S3, EC2, VPC, network, RDS, Lambda, ECS,
  Secrets Manager, Access Analyzer, account, and tagging.
- Report formats: console, JSON, CSV, and Markdown.
- Slack notifier for findings.
- Finding suppressions and TOML configuration.
- Multi-region scanning.

[Unreleased]: https://github.com/mstrugarevic1/aws-security-auditor/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/mstrugarevic1/aws-security-auditor/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/mstrugarevic1/aws-security-auditor/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/mstrugarevic1/aws-security-auditor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mstrugarevic1/aws-security-auditor/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mstrugarevic1/aws-security-auditor/releases/tag/v0.1.0
