"""Test client that replays synthetic, normalized API responses."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from gcp_posture.client import (
    AllowedProtocol,
    AuditLogTypeConfig,
    EffectiveAuditConfig,
    FirewallRule,
    PolicyBinding,
    ServiceAccount,
    ServiceAccountKey,
)
from gcp_posture.errors import (
    NotAssessedError,
    PermissionDeniedError,
    ProviderError,
)

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "gcp"


class RecordedClient:
    def __init__(self, response: dict[str, Any]) -> None:
        self._response = response
        self.project_id = str(response.get("project_id", "synthetic-project"))

    def _raise_recorded_error(self) -> None:
        error = self._response.get("error")
        if error:
            message = str(error.get("message", "Recorded provider error"))
            if error.get("type") == "permission_denied":
                raise PermissionDeniedError(message)
            raise ProviderError(message)

    @classmethod
    def from_fixture(cls, name: str) -> "RecordedClient":
        with (FIXTURE_DIR / name).open(encoding="utf-8") as fixture:
            return cls(json.load(fixture))

    def list_buckets(self) -> list[str]:
        self._raise_recorded_error()
        return [str(bucket["name"]) for bucket in self._response.get("buckets", [])]

    def get_bucket_iam_policy(self, bucket: str) -> list[PolicyBinding]:
        self._raise_recorded_error()
        for item in self._response.get("buckets", []):
            if item["name"] == bucket:
                return [
                    PolicyBinding(
                        role=str(binding["role"]),
                        members=tuple(str(member) for member in binding["members"]),
                    )
                    for binding in item.get("bindings", [])
                ]
        return []

    def get_bucket_public_access_prevention(self, bucket: str) -> str:
        self._raise_recorded_error()
        for item in self._response.get("buckets", []):
            if item["name"] == bucket:
                return str(item["public_access_prevention"])
        raise ProviderError(f"No recorded bucket metadata for {bucket}")

    def get_bucket_uniform_bucket_level_access(self, bucket: str) -> bool | None:
        self._raise_recorded_error()
        for item in self._response.get("buckets", []):
            if item["name"] == bucket:
                state = item.get("uniform_bucket_level_access")
                return bool(state) if state is not None else None
        raise ProviderError(f"No recorded bucket metadata for {bucket}")

    def list_firewall_rules(self) -> list[FirewallRule]:
        self._raise_recorded_error()
        return [
            FirewallRule(
                name=str(rule["name"]),
                direction=str(rule["direction"]),
                source_ranges=tuple(str(value) for value in rule["source_ranges"]),
                allowed=tuple(
                    AllowedProtocol(
                        protocol=str(allowed["protocol"]),
                        ports=(
                            tuple(str(port) for port in allowed["ports"])
                            if "ports" in allowed
                            else None
                        ),
                    )
                    for allowed in rule["allowed"]
                ),
                disabled=bool(rule.get("disabled", False)),
            )
            for rule in self._response.get("firewall_rules", [])
        ]

    def get_project_number(self) -> str:
        self._raise_recorded_error()
        return str(self._response.get("project_number", ""))

    def get_project_iam_policy(self) -> list[PolicyBinding]:
        self._raise_recorded_error()
        return [
            PolicyBinding(
                role=str(binding["role"]),
                members=tuple(str(member) for member in binding["members"]),
            )
            for binding in self._response.get("project_iam_policy", [])
        ]

    def list_service_accounts(self) -> list[ServiceAccount]:
        self._raise_recorded_error()
        return [
            ServiceAccount(email=str(account["email"]))
            for account in self._response.get("service_accounts", [])
        ]

    def list_service_account_keys(
        self, service_account_email: str
    ) -> list[ServiceAccountKey]:
        self._raise_recorded_error()
        for account in self._response.get("service_accounts", []):
            if account["email"] != service_account_email:
                continue
            return [
                ServiceAccountKey(
                    key_id=str(key["key_id"]),
                    key_type=str(key["key_type"]),
                    valid_after=_parse_datetime(key.get("valid_after")),
                    valid_before=_parse_datetime(key.get("valid_before")),
                    disabled=bool(key.get("disabled", False)),
                )
                for key in account.get("keys", [])
            ]
        return []

    def get_effective_audit_config(self, service: str) -> EffectiveAuditConfig:
        self._raise_recorded_error()
        audit_types = self._response.get("audit_log_types", {})
        if service not in audit_types:
            raise NotAssessedError(
                f"Effective audit logging policy is unavailable for {service}"
            )
        exemptions = self._response.get("audit_log_exemptions", {}).get(service, {})
        return EffectiveAuditConfig(
            audit_log_configs=tuple(
                AuditLogTypeConfig(
                    log_type=str(log_type),
                    exempted_members=tuple(
                        str(member) for member in exemptions.get(log_type, [])
                    ),
                )
                for log_type in audit_types[service]
            )
        )


def _parse_datetime(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))
