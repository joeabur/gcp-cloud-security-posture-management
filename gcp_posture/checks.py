"""Initial storage and firewall posture checks."""

import ipaddress
from typing import Protocol

from gcp_posture.client import AllowedProtocol, SecurityClient
from gcp_posture.errors import NotAssessedError
from gcp_posture.models import (
    CheckResult,
    CheckStatus,
    Finding,
    Remediation,
    Severity,
)


class Check(Protocol):
    check_id: str

    def run(self, client: SecurityClient) -> CheckResult: ...


class PublicBucketIamCheck:
    check_id = "gcs.public_bucket_iam"

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for bucket in client.list_buckets():
            public_members: list[str] = []
            public_roles: set[str] = set()
            for binding in client.get_bucket_iam_policy(bucket):
                members = {
                    member
                    for member in binding.members
                    if member in {"allUsers", "allAuthenticatedUsers"}
                }
                if members:
                    public_members.extend(members)
                    public_roles.add(binding.role)
            if public_members:
                findings.append(
                    Finding(
                        id=f"{self.check_id}:{bucket}",
                        severity=Severity.HIGH,
                        resource=bucket,
                        evidence={
                            "members": ", ".join(sorted(set(public_members))),
                            "roles": ", ".join(sorted(public_roles)),
                        },
                        remediation=Remediation(
                            guidance="Remove public IAM members from the bucket "
                            "policy and grant access only to required identities.",
                            gcloud_example=(
                                "gcloud storage buckets remove-iam-policy-binding "
                                "gs://BUCKET_NAME --member=allUsers "
                                "--role=roles/storage.objectViewer"
                            ),
                            terraform_example=(
                                "Remove the allUsers "
                                "google_storage_bucket_iam_member resource."
                            ),
                        ),
                    )
                )
        if findings:
            return CheckResult(self.check_id, CheckStatus.FAIL, tuple(findings))
        return CheckResult(self.check_id, CheckStatus.PASS)


class PublicAccessPreventionCheck:
    check_id = "gcs.public_access_prevention"

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for bucket in client.list_buckets():
            state = client.get_bucket_public_access_prevention(bucket)
            if state == "unknown":
                raise NotAssessedError(
                    f"Effective public access prevention is unknown for {bucket}"
                )
            if state not in {"enforced", "not_enforced"}:
                raise NotAssessedError(
                    f"Unrecognized public access prevention state for {bucket}"
                )
            if state == "not_enforced":
                findings.append(
                    Finding(
                        id=f"{self.check_id}:{bucket}",
                        severity=Severity.MEDIUM,
                        resource=bucket,
                        evidence={"public_access_prevention": state},
                        remediation=Remediation(
                            guidance="Enforce public access prevention on the "
                            "bucket or an applicable parent policy.",
                            gcloud_example=(
                                "gcloud storage buckets update gs://BUCKET_NAME "
                                "--public-access-prevention"
                            ),
                            terraform_example=(
                                'Set public_access_prevention = "enforced" on the '
                                "google_storage_bucket resource."
                            ),
                        ),
                    )
                )
        if findings:
            return CheckResult(self.check_id, CheckStatus.FAIL, tuple(findings))
        return CheckResult(self.check_id, CheckStatus.PASS)


class UniformBucketLevelAccessCheck:
    check_id = "gcs.uniform_bucket_level_access"

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for bucket in client.list_buckets():
            enabled = client.get_bucket_uniform_bucket_level_access(bucket)
            if enabled is None:
                raise NotAssessedError(
                    f"Uniform bucket-level access state is unknown for {bucket}"
                )
            if enabled:
                continue
            findings.append(
                Finding(
                    id=f"{self.check_id}:{bucket}",
                    severity=Severity.MEDIUM,
                    resource=bucket,
                    evidence={"uniform_bucket_level_access": enabled},
                    remediation=Remediation(
                        guidance=(
                            "Enable uniform bucket-level access and manage "
                            "permissions with IAM."
                        ),
                        gcloud_example=(
                            "gcloud storage buckets update gs://BUCKET_NAME "
                            "--uniform-bucket-level-access"
                        ),
                        terraform_example=(
                            "Set uniform_bucket_level_access = true on the "
                            "google_storage_bucket resource."
                        ),
                    ),
                )
            )
        if findings:
            return CheckResult(self.check_id, CheckStatus.FAIL, tuple(findings))
        return CheckResult(self.check_id, CheckStatus.PASS)


class PublicAdminPortsCheck:
    check_id = "compute.public_admin_ports"
    _ADMIN_PORTS = (22, 3389)

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for rule in client.list_firewall_rules():
            if rule.disabled or rule.direction.upper() != "INGRESS":
                continue
            public_ranges = tuple(
                source_range
                for source_range in rule.source_ranges
                if self._is_anywhere(source_range)
            )
            if not public_ranges:
                continue
            exposed_ports = sorted(
                {
                    port
                    for port in self._ADMIN_PORTS
                    if any(self._allows_port(allowed, port) for allowed in rule.allowed)
                }
            )
            if exposed_ports:
                findings.append(
                    Finding(
                        id=f"{self.check_id}:{rule.name}",
                        severity=Severity.HIGH,
                        resource=rule.name,
                        evidence={
                            "source_ranges": ", ".join(sorted(public_ranges)),
                            "ports": ", ".join(str(port) for port in exposed_ports),
                            "direction": rule.direction.upper(),
                        },
                        remediation=Remediation(
                            guidance="Restrict ingress source ranges and management "
                            "ports to approved administrative networks.",
                            gcloud_example=(
                                "gcloud compute firewall-rules update RULE_NAME "
                                "--source-ranges=TRUSTED_CIDR"
                            ),
                            terraform_example=(
                                "Restrict source_ranges and allowed ports on the "
                                "google_compute_firewall resource."
                            ),
                        ),
                    )
                )
        if findings:
            return CheckResult(self.check_id, CheckStatus.FAIL, tuple(findings))
        return CheckResult(self.check_id, CheckStatus.PASS)

    @staticmethod
    def _is_anywhere(source_range: str) -> bool:
        try:
            return ipaddress.ip_network(source_range, strict=False).prefixlen == 0
        except ValueError as error:
            raise NotAssessedError(
                f"Could not interpret firewall source range {source_range!r}"
            ) from error

    @staticmethod
    def _allows_port(allowed: AllowedProtocol, port: int) -> bool:
        protocol = allowed.protocol.lower()
        if protocol == "all":
            return True
        if protocol != "tcp":
            return False
        if allowed.ports is None:
            return True
        for port_spec in allowed.ports:
            start, end = PublicAdminPortsCheck._parse_port_spec(port_spec)
            if start <= port <= end:
                return True
        return False

    @staticmethod
    def _parse_port_spec(port_spec: str) -> tuple[int, int]:
        parts = port_spec.split("-", maxsplit=1)
        try:
            start = int(parts[0])
            end = int(parts[-1])
        except ValueError as error:
            raise NotAssessedError(
                f"Could not interpret firewall port range {port_spec!r}"
            ) from error
        if not (0 <= start <= end <= 65535):
            raise NotAssessedError(
                f"Firewall port range is outside the valid range: {port_spec!r}"
            )
        return start, end


class PublicAllPortsIngressCheck:
    check_id = "compute.public_all_ports_ingress"

    def run(self, client: SecurityClient) -> CheckResult:
        findings: list[Finding] = []
        for rule in client.list_firewall_rules():
            if rule.disabled or rule.direction.upper() != "INGRESS":
                continue
            public_ranges = tuple(
                source_range
                for source_range in rule.source_ranges
                if PublicAdminPortsCheck._is_anywhere(source_range)
            )
            if not public_ranges or not any(
                self._allows_all_ports(allowed) for allowed in rule.allowed
            ):
                continue
            findings.append(
                Finding(
                    id=f"{self.check_id}:{rule.name}",
                    severity=Severity.CRITICAL,
                    resource=rule.name,
                    evidence={
                        "source_ranges": ", ".join(sorted(public_ranges)),
                        "protocols": ", ".join(
                            sorted({allowed.protocol for allowed in rule.allowed})
                        ),
                    },
                    remediation=Remediation(
                        guidance=(
                            "Disable the broad ingress rule or narrow its source "
                            "ranges, protocols, and ports."
                        ),
                        gcloud_example=(
                            "gcloud compute firewall-rules update RULE_NAME "
                            "--source-ranges=TRUSTED_CIDR"
                        ),
                        terraform_example=(
                            "Restrict source_ranges and allowed blocks on the "
                            "google_compute_firewall resource."
                        ),
                    ),
                )
            )
        if findings:
            return CheckResult(self.check_id, CheckStatus.FAIL, tuple(findings))
        return CheckResult(self.check_id, CheckStatus.PASS)

    @staticmethod
    def _allows_all_ports(allowed: AllowedProtocol) -> bool:
        protocol = allowed.protocol.lower()
        if protocol == "all":
            return True
        if protocol not in {"tcp", "udp"}:
            return False
        if allowed.ports is None:
            return True
        intervals = sorted(
            PublicAdminPortsCheck._parse_port_spec(port_spec)
            for port_spec in allowed.ports
        )
        next_uncovered = 0
        for start, end in intervals:
            if start > next_uncovered:
                return False
            next_uncovered = max(next_uncovered, end + 1)
            if next_uncovered > 65535:
                return True
        return False
