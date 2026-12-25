# Installation

Requires Python 3.11+.

Releases are published on the
[Releases page](https://github.com/mstrugarevic1/aws-security-auditor/releases) as a wheel.
This project is not published on PyPI, so install from a release URL. Replace `X.Y.Z` with the
release version.

With `pipx`, which keeps the tool in its own virtualenv:

```bash
pipx install https://github.com/mstrugarevic1/aws-security-auditor/releases/download/vX.Y.Z/aws_security_auditor-X.Y.Z-py3-none-any.whl
```

With `pip`, into an existing virtualenv:

```bash
python -m pip install https://github.com/mstrugarevic1/aws-security-auditor/releases/download/vX.Y.Z/aws_security_auditor-X.Y.Z-py3-none-any.whl
```

Both install the `aws-security-auditor` command and pull `boto3`, `rich`, and `typer` from
PyPI. Check the install:

```bash
aws-security-auditor --help
```

## Upgrade

Install the wheel URL of a newer tag. With `pipx` use `pipx install --force`.

## Install from source

```bash
git clone https://github.com/mstrugarevic1/aws-security-auditor.git
cd aws-security-auditor
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```
