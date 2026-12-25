"""Provider-neutral, read-only data contracts for audit checks."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol


@dataclass(frozen=True)
class ServiceAccount:
    email: str


@dataclass(frozen=True)
class ServiceAccountKey:
    key_id: str
    key_type: str
    valid_after: datetime | None
    valid_before: datetime | None
    disabled: bool = False


@dataclass(frozen=True)
class AuditLogTypeConfig:
    log_type: str
    exempted_members: tuple[str, ...] = ()


@dataclass(frozen=True)
class EffectiveAuditConfig:
    audit_log_configs: tuple[AuditLogTypeConfig, ...]


@dataclass(frozen=True)
class PolicyBinding:
    role: str
    members: tuple[str, ...]


@dataclass(frozen=True)
class AllowedProtocol:
    protocol: str
    ports: tuple[str, ...] | None = None


@dataclass(frozen=True)
class FirewallRule:
    name: str
    direction: str
    source_ranges: tuple[str, ...]
    allowed: tuple[AllowedProtocol, ...]
    disabled: bool = False


class SecurityClient(Protocol):
    """Read-only operations required by the current checks."""

    project_id: str

    def list_buckets(self) -> Sequence[str]: ...

    def get_bucket_iam_policy(self, bucket: str) -> Sequence[PolicyBinding]: ...

    def get_bucket_public_access_prevention(self, bucket: str) -> str: ...

    def get_bucket_uniform_bucket_level_access(self, bucket: str) -> bool | None: ...

    def list_firewall_rules(self) -> Sequence[FirewallRule]: ...

    def get_project_number(self) -> str: ...

    def get_project_iam_policy(self) -> Sequence[PolicyBinding]: ...

    def list_service_accounts(self) -> Sequence[ServiceAccount]: ...

    def list_service_account_keys(
        self, service_account_email: str
    ) -> Sequence[ServiceAccountKey]: ...

    def get_effective_audit_config(self, service: str) -> EffectiveAuditConfig: ...
