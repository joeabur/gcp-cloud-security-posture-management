"""Provider-neutral, read-only data contracts for audit checks."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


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

    def list_buckets(self) -> Sequence[str]: ...

    def get_bucket_iam_policy(self, bucket: str) -> Sequence[PolicyBinding]: ...

    def get_bucket_public_access_prevention(self, bucket: str) -> str: ...

    def list_firewall_rules(self) -> Sequence[FirewallRule]: ...
