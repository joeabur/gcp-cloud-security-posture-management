"""Test client that replays synthetic, normalized API responses."""

import json
from pathlib import Path
from typing import Any

from gcp_posture.client import AllowedProtocol, FirewallRule, PolicyBinding
from gcp_posture.errors import PermissionDeniedError, ProviderError

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "gcp"


class RecordedClient:
    def __init__(self, response: dict[str, Any]) -> None:
        self._response = response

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
