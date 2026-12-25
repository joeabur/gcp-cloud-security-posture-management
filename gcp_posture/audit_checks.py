"""Audit logging posture checks."""

from collections.abc import Sequence

from gcp_posture.client import SecurityClient
from gcp_posture.models import (
    CheckResult,
    CheckStatus,
    Finding,
    Remediation,
    Severity,
)

_AUDITED_SERVICES = (
    "storage.googleapis.com",
    "compute.googleapis.com",
    "iam.googleapis.com",
)


class RequiredAuditLogsCheck:
    def __init__(self, log_types: frozenset[str]) -> None:
        supported = {"ADMIN_READ", "DATA_READ", "DATA_WRITE"}
        if not log_types or not log_types <= supported:
            raise ValueError(f"Unsupported audit log types: {log_types}")
        self.log_types = log_types
        self.check_id = (
            "logging.admin_read_audit"
            if log_types == {"ADMIN_READ"}
            else "logging.data_access_audit"
        )

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for service in _AUDITED_SERVICES:
            enabled = client.get_effective_audit_log_types(service)
            missing = self.log_types - enabled
            if not missing:
                continue
            audit_blocks = "\n".join(
                f'  audit_log_config {{\n    log_type = "{log_type}"\n  }}'
                for log_type in sorted(missing)
            )
            findings.append(
                Finding(
                    id=f"{self.check_id}:{service}",
                    severity=Severity.MEDIUM,
                    resource=f"projects/{client.project_id}",
                    evidence={
                        "service": service,
                        "missing_log_types": ", ".join(sorted(missing)),
                        "enabled_log_types": ", ".join(sorted(enabled)),
                    },
                    remediation=Remediation(
                        guidance=(
                            f"Enable {', '.join(sorted(missing))} audit logging "
                            f"for {service}. "
                            "Review inherited organization and folder policy before "
                            "changing project policy."
                        ),
                        gcloud_example=(
                            "Export the current policy with "
                            "`gcloud projects get-iam-policy PROJECT_ID "
                            "--format=json`, "
                            "add the auditConfigs entry, review the full policy, "
                            "then submit it with `gcloud projects set-iam-policy "
                            "PROJECT_ID policy.json`."
                        ),
                        terraform_example=(
                            'resource "google_project_iam_audit_config" "audit" {\n'
                            "  project = var.project_id\n"
                            f'  service = "{service}"\n'
                            f"{audit_blocks}\n"
                            "}"
                        ),
                    ),
                )
            )
        if findings:
            return CheckResult(self.check_id, CheckStatus.FAIL, tuple(findings))
        return CheckResult(self.check_id, CheckStatus.PASS)


def audit_log_check_registry() -> Sequence[RequiredAuditLogsCheck]:
    return tuple(
        RequiredAuditLogsCheck(log_types)
        for log_types in (
            frozenset({"ADMIN_READ"}),
            frozenset({"DATA_READ", "DATA_WRITE"}),
        )
    )
