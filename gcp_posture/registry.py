"""Registration and execution of independent security checks."""

from collections.abc import Iterable
from datetime import UTC, datetime

from gcp_posture.audit_checks import audit_log_check_registry
from gcp_posture.checks import (
    Check,
    PublicAccessPreventionCheck,
    PublicAdminPortsCheck,
    PublicAllPortsIngressCheck,
    PublicBucketIamCheck,
    UniformBucketLevelAccessCheck,
)
from gcp_posture.client import SecurityClient
from gcp_posture.errors import (
    NotAssessedError,
    PermissionDeniedError,
    ProviderError,
)
from gcp_posture.iam_checks import (
    BasicProjectRolesCheck,
    DefaultComputeServiceAccountEditorCheck,
    OldUserManagedServiceAccountKeysCheck,
    PublicProjectIamCheck,
    UserManagedServiceAccountKeysCheck,
)
from gcp_posture.models import CheckResult, CheckStatus


class CheckRegistry:
    def __init__(self, checks: Iterable[Check]) -> None:
        registered = tuple(checks)
        check_ids = [check.check_id for check in registered]
        if len(check_ids) != len(set(check_ids)):
            raise ValueError("Check IDs must be unique")
        self._checks = registered

    @property
    def check_ids(self) -> tuple[str, ...]:
        return tuple(check.check_id for check in self._checks)

    def run_all(self, client: SecurityClient) -> tuple[CheckResult, ...]:
        results: list[CheckResult] = []
        for check in self._checks:
            try:
                result = check.run(client)
            except PermissionDeniedError:
                result = CheckResult(
                    check_id=check.check_id,
                    status=CheckStatus.NOT_ASSESSED,
                    detail="Required permission was denied.",
                )
            except NotAssessedError as error:
                result = CheckResult(
                    check_id=check.check_id,
                    status=CheckStatus.NOT_ASSESSED,
                    detail=str(error),
                )
            except ProviderError as error:
                result = CheckResult(
                    check_id=check.check_id,
                    status=CheckStatus.ERROR,
                    detail=str(error),
                )
            if result.check_id != check.check_id:
                raise ValueError(
                    f"Check {check.check_id!r} returned result for {result.check_id!r}"
                )
            results.append(result)
        return tuple(results)


def default_registry(now: datetime | None = None) -> CheckRegistry:
    reference_time = now or datetime.now(UTC)
    return CheckRegistry(
        [
            PublicBucketIamCheck(),
            PublicAccessPreventionCheck(),
            UniformBucketLevelAccessCheck(),
            PublicAdminPortsCheck(),
            PublicAllPortsIngressCheck(),
            BasicProjectRolesCheck(),
            PublicProjectIamCheck(),
            DefaultComputeServiceAccountEditorCheck(),
            UserManagedServiceAccountKeysCheck(now=reference_time),
            OldUserManagedServiceAccountKeysCheck(now=reference_time),
            *audit_log_check_registry(),
        ]
    )
