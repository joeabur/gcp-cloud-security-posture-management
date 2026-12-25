"""Typed models shared by checks and report renderers."""

from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CheckStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_ASSESSED = "NOT_ASSESSED"


type EvidenceValue = str | int | float | bool | None


@dataclass(frozen=True)
class Remediation:
    guidance: str
    gcloud_example: str
    terraform_example: str


@dataclass(frozen=True)
class Finding:
    id: str
    severity: Severity
    resource: str
    evidence: dict[str, EvidenceValue]
    remediation: Remediation


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    status: CheckStatus
    findings: tuple[Finding, ...] = ()
    detail: str | None = None

    def __post_init__(self) -> None:
        if self.status is CheckStatus.PASS and self.findings:
            raise ValueError("A passing check cannot contain findings")
        if self.status is CheckStatus.FAIL and not self.findings:
            raise ValueError("A failing check must contain at least one finding")
        if self.status in (CheckStatus.ERROR, CheckStatus.NOT_ASSESSED):
            if not self.detail:
                raise ValueError(f"{self.status.value} results require detail")
            if self.findings:
                raise ValueError(f"{self.status.value} results cannot contain findings")
