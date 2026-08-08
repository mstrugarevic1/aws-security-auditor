# Roadmap

This roadmap describes direction, not commitments. Items may move, change, or be dropped.

## Priority

| Priority | Meaning |
| --- | --- |
| `P1` | High value, likely next. |
| `P2` | Useful, but not blocking current users. |
| `P3` | Nice to have; only build with a clear use case. |

## Items

| Status | Priority | Area | Item | Release | Notes |
| --- | --- | --- | --- | --- | --- |
| Planned | `P1` | Findings | Add filters by severity, service, check ID, and region. | - | Makes large reports usable without changing scan behavior. |
| Planned | `P1` | CI | Fail only when new findings exceed a configured severity threshold. | - | Lets teams prevent regressions without failing forever on known findings. |
| Planned | `P1` | State | Add baseline and diff scanning. | - | Separates new, resolved, and unchanged findings. |
| Planned | `P1` | State | Use stable finding identity: account ID, region, check ID, resource ID. | - | Required for reliable baseline comparisons. |
| Planned | `P2` | Checks | Detect unsupported EKS Kubernetes versions. | - | Needs a dependency-safe support-status source. |
| Planned | `P2` | Output | Add SARIF output. | - | Useful for GitHub code-scanning style workflows. |
| Planned | `P3` | Accounts | Add AWS Organizations multi-account scanning. | - | Useful for larger estates, but adds auth and runtime complexity. |
| Planned | `P3` | Runtime | Add scheduled ECS or Kubernetes execution examples. | - | Helpful only if users actually run it on a schedule. |
| Done | `P2` | Output | Add HTML reports. | `v0.3.0` | Added `--output html` and file output support. |
| Done | `P2` | Checks | Add EKS security findings. | `v0.3.0` | Covers public API endpoints, broad endpoint CIDRs, control-plane logging, secrets encryption, and unsafe managed node group remote access. Unsupported Kubernetes version detection remains planned. |
| Done | `P2` | Output | Fix `--output table --output-file`. | `v0.2.0` | Writes table text instead of Markdown. |
| Done | `P2` | Config | Standardize config precedence. | `v0.2.0` | CLI arguments, then config file, then application defaults. |
| Done | `P2` | CLI | Add `--version`, `list-checks`, and `list-services`. | `v0.2.0` | Exposes version and inventory commands. |
| Done | `P2` | CI | Improve automation exit codes. | `v0.2.0` | Operational setup errors exit with code `2`. |
| Done | `P2` | Tests | Cover output formats, config precedence, AWS API errors, invalid profiles, and invalid regions. | `v0.2.0` | Keeps CLI and scanner behavior stable. |

## Check Selection Rule

New checks should catch common AWS risks with low false-positive noise. Prefer checks that identify
direct exposure, weak identity posture, missing encryption, missing backups, or expensive unused
resources. Avoid shallow compliance-only checks unless users ask for them.

## Not Planned

| Item | Reason |
| --- | --- |
| Automatic remediation | The tool is intentionally read-only. |
| Replacement for AWS Config, Security Hub, Prowler, or a formal assessment | This project is a focused snapshot scanner. |
| Plugin framework | Adds complexity before there is a clear extension model. |
| Large collection of shallow checks | More checks are not useful if they create noise. |
| Container publishing | Add only if there is a real container runtime use case. |
| Security Hub integration | Useful later, but not needed for the current CLI workflow. |
