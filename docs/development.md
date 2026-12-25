# Development

```bash
python -m pip install -e ".[dev]" -c requirements-dev.lock
ruff check .
mypy src
pytest
```

CI runs those commands without AWS credentials and without integration tests against a real account.
It also runs `pip-audit -r requirements-dev.lock`.

All AWS calls pass through a read-only client wrapper. An operation that is not in
`ALLOWED_OPERATIONS` (`src/aws_security_auditor/readonly_client.py`), such as `delete_volume` or
`stop_instances`, raises before boto3 is called. When adding a List, Get or Describe operation
there, also add its action to [examples/iam-policy.json](../examples/iam-policy.json).

See [Releasing](releasing.md) for the release steps.
