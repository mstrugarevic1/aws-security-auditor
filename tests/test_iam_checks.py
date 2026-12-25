from __future__ import annotations

from datetime import UTC, datetime, timedelta

from botocore.exceptions import ClientError

from aws_security_auditor.checks.iam import scan_iam


class FakeIam:
    def paginate(self, operation: str, **kwargs: object):
        old = datetime.now(UTC) - timedelta(days=120)
        if operation == "list_users":
            return iter([[{"Users": [{"UserName": "alice", "CreateDate": old}]}][0]])
        if operation == "list_access_keys":
            return iter(
                [
                    [
                        {
                            "AccessKeyMetadata": [
                                {"AccessKeyId": "AKIAOLD", "Status": "Active", "CreateDate": old}
                            ]
                        }
                    ][0]
                ]
            )
        if operation == "list_mfa_devices":
            return iter([{"MFADevices": []}])
        if operation == "list_user_policies":
            return iter([{"PolicyNames": ["inline"]}])
        if operation == "get_account_authorization_details":
            return iter(
                [
                    {
                        "UserDetailList": [
                            {
                                "UserName": "admin-user",
                                "AttachedManagedPolicies": [
                                    {"PolicyName": "AdministratorAccess"}
                                ],
                            }
                        ],
                        "GroupDetailList": [
                            {
                                "GroupName": "admins",
                                "AttachedManagedPolicies": [
                                    {
                                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
                                    }
                                ],
                            }
                        ],
                        "RoleDetailList": [
                            {
                                "RoleName": "admin-role",
                                "AttachedManagedPolicies": [
                                    {"PolicyName": "AdministratorAccess"}
                                ],
                            }
                        ],
                    }
                ]
            )
        raise AssertionError(operation)

    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        if operation == "get_account_summary":
            return {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}}
        if operation == "get_account_password_policy":
            return {"PasswordPolicy": {"MinimumPasswordLength": 8}}
        if operation == "get_login_profile":
            return {"LoginProfile": {}}
        if operation == "get_access_key_last_used":
            return {"AccessKeyLastUsed": {}}
        raise ClientError({"Error": {"Code": "NoSuchEntity"}}, operation)


def test_old_access_key_and_missing_mfa() -> None:
    result = scan_iam(FakeIam(), 90)  # type: ignore[arg-type]
    assert {"IAM_OLD_ACCESS_KEY", "IAM_UNUSED_ACCESS_KEY", "IAM_USER_NO_MFA"} <= {
        f.check_id for f in result.findings
    }
    assert {
        "IAM_ROOT_MFA_DISABLED",
        "IAM_ROOT_ACCESS_KEYS_PRESENT",
        "IAM_WEAK_PASSWORD_POLICY",
        "IAM_USER_ADMINISTRATOR_ACCESS",
        "IAM_GROUP_ADMINISTRATOR_ACCESS",
        "IAM_ROLE_ADMINISTRATOR_ACCESS",
    } <= {f.check_id for f in result.findings}


def _denied(operation: str) -> ClientError:
    return ClientError({"Error": {"Code": "AccessDenied"}}, operation)


class FailingIam(FakeIam):
    """Fails the given operations, optionally only for one user."""

    def __init__(self, *operations: str, user: str | None = None):
        self.operations = operations
        self.user = user

    def _check(self, operation: str, kwargs: dict[str, object]) -> None:
        if operation in self.operations and self.user in (None, kwargs.get("UserName")):
            raise _denied(operation)

    def paginate(self, operation: str, **kwargs: object):
        self._check(operation, kwargs)
        if operation == "list_users":
            return iter([{"Users": [{"UserName": "alice"}, {"UserName": "bob"}]}])
        return super().paginate(operation, **kwargs)

    def call(self, operation: str, **kwargs: object) -> dict[str, object]:
        self._check(operation, kwargs)
        return super().call(operation, **kwargs)


def test_iam_checks_are_isolated() -> None:
    expected = {
        "get_account_summary": "IAM_ROOT_MFA_DISABLED",
        "get_account_password_policy": "IAM_WEAK_PASSWORD_POLICY",
        "get_account_authorization_details": "IAM_ROLE_ADMINISTRATOR_ACCESS",
        "list_users": "IAM_USER_NO_MFA",
    }
    for operation, missing in expected.items():
        result = scan_iam(FailingIam(operation), 90)  # type: ignore[arg-type]
        found = {f.check_id for f in result.findings}

        assert len(result.errors) == 1
        assert result.checks == 7
        assert missing not in found
        assert set(expected.values()) - {missing} <= found


def test_failing_iam_user_does_not_stop_other_users_or_checks() -> None:
    iam = FailingIam("get_login_profile", user="alice")
    result = scan_iam(iam, 90)  # type: ignore[arg-type]

    no_mfa = [f.resource_id for f in result.findings if f.check_id == "IAM_USER_NO_MFA"]
    inline = [
        f.resource_id for f in result.findings if f.check_id == "IAM_DIRECT_INLINE_USER_POLICY"
    ]
    assert no_mfa == ["bob"]
    assert inline == ["alice", "bob"]
    assert len(result.errors) == 1
    assert "alice" in result.errors[0].message
