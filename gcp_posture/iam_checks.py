"""IAM and service-account posture checks."""

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from gcp_posture.client import SecurityClient, ServiceAccountKey
from gcp_posture.errors import NotAssessedError
from gcp_posture.models import (
    CheckResult,
    CheckStatus,
    Finding,
    Remediation,
    Severity,
)

_PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
_BASIC_ROLES = {"roles/owner", "roles/editor", "roles/viewer"}


class BasicProjectRolesCheck:
    check_id = "iam.basic_project_roles"

    def run(self, client: SecurityClient) -> CheckResult:
        findings = [
            Finding(
                id=f"{self.check_id}:{binding.role}:{member}",
                severity=(
                    Severity.CRITICAL
                    if binding.role == "roles/owner"
                    else Severity.MEDIUM
                    if binding.role == "roles/viewer"
                    else Severity.HIGH
                ),
                resource=f"projects/{client.project_id}",
                evidence={"role": binding.role, "member": member},
                remediation=Remediation(
                    guidance=(
                        "Replace broad basic roles with the narrow predefined roles "
                        "required by the principal."
                    ),
                    gcloud_example=(
                        "gcloud projects remove-iam-policy-binding PROJECT_ID "
                        "--member=MEMBER --role=ROLE"
                    ),
                    terraform_example=(
                        "# Replace the broad role with the narrow role needed.\n"
                        'resource "google_project_iam_member" "least_privilege" {\n'
                        "  project = var.project_id\n"
                        '  role    = "roles/REQUIRED_ROLE"\n'
                        '  member  = "MEMBER"\n'
                        "}"
                    ),
                ),
            )
            for binding in client.get_project_iam_policy()
            if binding.role in _BASIC_ROLES
            for member in binding.members
            if member not in _PUBLIC_MEMBERS
        ]
        return _result(self.check_id, findings)


class PublicProjectIamCheck:
    check_id = "iam.public_project_principals"

    def run(self, client: SecurityClient) -> CheckResult:
        findings = [
            Finding(
                id=f"{self.check_id}:{binding.role}:{member}",
                severity=Severity.CRITICAL,
                resource=f"projects/{client.project_id}",
                evidence={"role": binding.role, "member": member},
                remediation=Remediation(
                    guidance="Remove public principals from project IAM policy.",
                    gcloud_example=(
                        "gcloud projects remove-iam-policy-binding PROJECT_ID "
                        "--member=allUsers --role=ROLE"
                    ),
                    terraform_example=(
                        "# Remove this public grant from Terraform state/config.\n"
                        'resource "google_project_iam_member" "public" {\n'
                        "  project = var.project_id\n"
                        '  role    = "roles/viewer"\n'
                        '  member  = "allUsers"\n'
                        "}"
                    ),
                ),
            )
            for binding in client.get_project_iam_policy()
            if binding.role
            for member in binding.members
            if member in _PUBLIC_MEMBERS
        ]
        return _result(self.check_id, findings)


class DefaultComputeServiceAccountEditorCheck:
    check_id = "iam.default_compute_service_account_editor"

    def run(self, client: SecurityClient) -> CheckResult:
        project_number = client.get_project_number()
        if not project_number.isdecimal():
            raise NotAssessedError("Project number was missing or malformed")
        member = (
            f"serviceAccount:{project_number}-compute@developer.gserviceaccount.com"
        )
        has_editor = any(
            binding.role == "roles/editor" and member in binding.members
            for binding in client.get_project_iam_policy()
        )
        if not has_editor:
            return CheckResult(self.check_id, CheckStatus.PASS)
        finding = Finding(
            id=f"{self.check_id}:{member}",
            severity=Severity.HIGH,
            resource=f"projects/{client.project_id}",
            evidence={"member": member, "role": "roles/editor"},
            remediation=Remediation(
                guidance=(
                    "Remove Editor from the default Compute Engine service account "
                    "and grant only the permissions required by its workloads."
                ),
                gcloud_example=(
                    "gcloud projects remove-iam-policy-binding PROJECT_ID "
                    "--member=serviceAccount:PROJECT_NUMBER-compute@developer."
                    "gserviceaccount.com --role=roles/editor"
                ),
                terraform_example=(
                    "# Remove the default service account's roles/editor grant.\n"
                    'resource "google_project_iam_member" "default_editor" {\n'
                    "  project = var.project_id\n"
                    '  role    = "roles/editor"\n'
                    '  member  = "serviceAccount:PROJECT_NUMBER-compute@developer.'
                    'gserviceaccount.com"\n'
                    "}"
                ),
            ),
        )
        return CheckResult(self.check_id, CheckStatus.FAIL, (finding,))


class UserManagedServiceAccountKeysCheck:
    check_id = "iam.user_managed_service_account_keys"

    def __init__(self, now: datetime | None = None) -> None:
        self._now = now or datetime.now(UTC)
        if self._now.tzinfo is None or self._now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for account in client.list_service_accounts():
            for key in client.list_service_account_keys(account.email):
                if not _active_user_managed_key(key, self._now):
                    continue
                findings.append(
                    Finding(
                        id=f"{self.check_id}:{account.email}:{key.key_id}",
                        severity=Severity.HIGH,
                        resource=f"{account.email}/keys/{key.key_id}",
                        evidence={
                            "service_account": account.email,
                            "key_id": key.key_id,
                            "key_type": key.key_type,
                        },
                        remediation=Remediation(
                            guidance=(
                                "Migrate workloads to short-lived credentials or "
                                "Workload Identity Federation, then revoke this key "
                                "after confirming it is unused."
                            ),
                            gcloud_example=(
                                "gcloud iam service-accounts keys delete KEY_ID "
                                "--iam-account=SERVICE_ACCOUNT_EMAIL"
                            ),
                            terraform_example=(
                                "# Remove the google_service_account_key resource "
                                "after workload migration. Do not output or commit "
                                "its private_key."
                            ),
                        ),
                    )
                )
        return _result(self.check_id, findings)


class OldUserManagedServiceAccountKeysCheck:
    check_id = "iam.old_user_managed_service_account_keys"
    _MAX_AGE = timedelta(days=90)

    def __init__(self, now: datetime | None = None) -> None:
        self._now = now or datetime.now(UTC)
        if self._now.tzinfo is None or self._now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for account in client.list_service_accounts():
            for key in client.list_service_account_keys(account.email):
                if not _active_user_managed_key(key, self._now):
                    continue
                created = key.valid_after
                if created is None:
                    raise NotAssessedError(
                        f"Creation time is unavailable for key {key.key_id}"
                    )
                _require_aware(created, key.key_id, "Creation")
                if created > self._now:
                    raise NotAssessedError(
                        f"Creation time is in the future for key {key.key_id}"
                    )
                age_days = (self._now - created).days
                if self._now - created <= self._MAX_AGE:
                    continue
                findings.append(
                    Finding(
                        id=f"{self.check_id}:{account.email}:{key.key_id}",
                        severity=Severity.HIGH,
                        resource=f"{account.email}/keys/{key.key_id}",
                        evidence={
                            "service_account": account.email,
                            "key_id": key.key_id,
                            "age_days": age_days,
                            "maximum_age_days": self._MAX_AGE.days,
                        },
                        remediation=Remediation(
                            guidance=(
                                "Rotate the key after confirming workload migration; "
                                "prefer short-lived credentials."
                            ),
                            gcloud_example=(
                                "gcloud iam service-accounts keys delete KEY_ID "
                                "--iam-account=SERVICE_ACCOUNT_EMAIL"
                            ),
                            terraform_example=(
                                "# Remove or rotate the google_service_account_key "
                                "resource after migration; prefer short-lived "
                                "credentials."
                            ),
                        ),
                    )
                )
        return _result(self.check_id, findings)


def _active_user_managed_key(key: ServiceAccountKey, now: datetime) -> bool:
    if key.key_type != "USER_MANAGED" or key.disabled:
        return False
    if key.valid_before is None:
        return True
    _require_aware(key.valid_before, key.key_id, "Expiration")
    return key.valid_before > now


def _require_aware(value: datetime, key_id: str, label: str) -> None:
    if value.tzinfo is None:
        raise NotAssessedError(f"{label} time is invalid for key {key_id}")
    try:
        offset = value.utcoffset()
    except (OverflowError, ValueError) as error:
        raise NotAssessedError(f"{label} time is invalid for key {key_id}") from error
    if offset is None:
        raise NotAssessedError(f"{label} time is invalid for key {key_id}")


def _result(check_id: str, findings: Sequence[Finding]) -> CheckResult:
    if findings:
        return CheckResult(check_id, CheckStatus.FAIL, tuple(findings))
    return CheckResult(check_id, CheckStatus.PASS)
