"""Registration and execution of independent security checks."""

from collections.abc import Iterable

from gcp_posture.checks import Check
from gcp_posture.client import SecurityClient
from gcp_posture.errors import (
    NotAssessedError,
    PermissionDeniedError,
    ProviderError,
)
from gcp_posture.models import CheckResult, CheckStatus


class CheckRegistry:
    def __init__(self, checks: Iterable[Check]) -> None:
        registered = tuple(checks)
        check_ids = [check.check_id for check in registered]
        if len(check_ids) != len(set(check_ids)):
            raise ValueError("Check IDs must be unique")
        self._checks = registered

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
