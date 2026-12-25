"""Pass/fail tests using recorded synthetic provider responses."""

import unittest
from datetime import UTC, datetime

from gcp_posture.audit_checks import audit_log_check_registry
from gcp_posture.checks import (
    PublicAccessPreventionCheck,
    PublicAdminPortsCheck,
    PublicAllPortsIngressCheck,
    PublicBucketIamCheck,
    UniformBucketLevelAccessCheck,
)
from gcp_posture.iam_checks import (
    BasicProjectRolesCheck,
    DefaultComputeServiceAccountEditorCheck,
    OldUserManagedServiceAccountKeysCheck,
    PublicProjectIamCheck,
    UserManagedServiceAccountKeysCheck,
)
from gcp_posture.models import CheckStatus
from gcp_posture.registry import CheckRegistry, default_registry
from tests.recorded_client import RecordedClient


class CheckTests(unittest.TestCase):
    def test_default_registry_contains_all_twelve_checks(self) -> None:
        registry = default_registry(now=datetime(2025, 1, 1, tzinfo=UTC))

        self.assertEqual(len(registry.check_ids), 12)
        self.assertEqual(len(set(registry.check_ids)), 12)

    def test_iam_key_and_audit_checks_have_pass_and_fail_fixtures(self) -> None:
        now = datetime(2025, 1, 1, tzinfo=UTC)
        checks = (
            (BasicProjectRolesCheck(), "iam-basic-role-fail.json"),
            (PublicProjectIamCheck(), "iam-public-binding-fail.json"),
            (
                DefaultComputeServiceAccountEditorCheck(),
                "iam-default-compute-editor-fail.json",
            ),
            (
                UserManagedServiceAccountKeysCheck(now=now),
                "iam-user-managed-keys-fail.json",
            ),
            (
                OldUserManagedServiceAccountKeysCheck(now=now),
                "iam-stale-keys-fail.json",
            ),
            (audit_log_check_registry()[0], "audit-admin-read-fail.json"),
            (audit_log_check_registry()[1], "audit-data-access-fail.json"),
        )
        passing_client = RecordedClient.from_fixture("security-checks-pass.json")

        for check, failing_fixture in checks:
            with self.subTest(check=check.check_id, result="pass"):
                self.assertEqual(check.run(passing_client).status, CheckStatus.PASS)
            with self.subTest(check=check.check_id, result="fail"):
                result = check.run(RecordedClient.from_fixture(failing_fixture))
                self.assertEqual(result.status, CheckStatus.FAIL)
                self.assertTrue(result.findings)
                self.assertTrue(result.findings[0].remediation.gcloud_example)
                self.assertTrue(result.findings[0].remediation.terraform_example)

    def test_missing_effective_audit_policy_is_not_assessed(self) -> None:
        check = audit_log_check_registry()[0]
        result = CheckRegistry([check]).run_all(
            RecordedClient({"project_id": "synthetic-posture-lab"})
        )[0]

        self.assertEqual(result.status, CheckStatus.NOT_ASSESSED)

    def test_public_bucket_iam_passes_and_fails_from_fixtures(self) -> None:
        check = PublicBucketIamCheck()
        passing = check.run(RecordedClient.from_fixture("storage-public-pass.json"))
        failing = check.run(RecordedClient.from_fixture("storage-public-fail.json"))

        self.assertEqual(passing.status, CheckStatus.PASS)
        self.assertEqual(failing.status, CheckStatus.FAIL)
        self.assertEqual(
            failing.findings[0].resource,
            "synthetic-public-bucket",
        )

    def test_public_access_prevention_passes_and_fails_from_fixtures(self) -> None:
        check = PublicAccessPreventionCheck()
        passing = check.run(
            RecordedClient.from_fixture("public-access-prevention-pass.json")
        )
        failing = check.run(
            RecordedClient.from_fixture("public-access-prevention-fail.json")
        )

        self.assertEqual(passing.status, CheckStatus.PASS)
        self.assertEqual(failing.status, CheckStatus.FAIL)
        self.assertEqual(
            failing.findings[0].evidence["public_access_prevention"],
            "not_enforced",
        )

    def test_uniform_bucket_level_access_passes_and_fails_from_fixtures(self) -> None:
        check = UniformBucketLevelAccessCheck()
        passing = check.run(
            RecordedClient.from_fixture("uniform-bucket-level-access-pass.json")
        )
        failing = check.run(
            RecordedClient.from_fixture("uniform-bucket-level-access-fail.json")
        )

        self.assertEqual(passing.status, CheckStatus.PASS)
        self.assertEqual(failing.status, CheckStatus.FAIL)
        self.assertEqual(
            failing.findings[0].evidence["uniform_bucket_level_access"],
            False,
        )

    def test_public_admin_ports_passes_and_fails_from_fixtures(self) -> None:
        check = PublicAdminPortsCheck()
        passing = check.run(
            RecordedClient.from_fixture("firewall-admin-ports-pass.json")
        )
        failing = check.run(
            RecordedClient.from_fixture("firewall-admin-ports-fail.json")
        )

        self.assertEqual(passing.status, CheckStatus.PASS)
        self.assertEqual(failing.status, CheckStatus.FAIL)
        self.assertEqual(len(failing.findings), 2)

    def test_public_all_ports_ingress_passes_and_fails_from_fixtures(self) -> None:
        check = PublicAllPortsIngressCheck()
        passing = check.run(RecordedClient.from_fixture("firewall-all-ports-pass.json"))
        failing = check.run(RecordedClient.from_fixture("firewall-all-ports-fail.json"))

        self.assertEqual(passing.status, CheckStatus.PASS)
        self.assertEqual(failing.status, CheckStatus.FAIL)
        self.assertEqual(len(failing.findings), 2)

    def test_permission_denied_is_not_assessed(self) -> None:
        registry = CheckRegistry([PublicBucketIamCheck()])
        result = registry.run_all(
            RecordedClient.from_fixture("permission-denied.json")
        )[0]

        self.assertEqual(result.status, CheckStatus.NOT_ASSESSED)
        assert result.detail is not None
        self.assertIn("permission", result.detail.lower())

    def test_provider_error_is_not_reported_as_pass(self) -> None:
        registry = CheckRegistry([PublicBucketIamCheck()])
        result = registry.run_all(RecordedClient.from_fixture("provider-error.json"))[0]

        self.assertEqual(result.status, CheckStatus.ERROR)
        assert result.detail is not None
        self.assertIn("provider request failed", result.detail)

    def test_unknown_bucket_policy_state_is_not_assessed(self) -> None:
        client = RecordedClient(
            {
                "buckets": [
                    {
                        "name": "synthetic-inherited-bucket",
                        "public_access_prevention": "unknown",
                    }
                ]
            }
        )
        result = CheckRegistry([PublicAccessPreventionCheck()]).run_all(client)[0]

        self.assertEqual(result.status, CheckStatus.NOT_ASSESSED)
        assert result.detail is not None
        self.assertIn("unknown", result.detail)

    def test_invalid_firewall_cidr_is_not_assessed(self) -> None:
        client = RecordedClient(
            {
                "firewall_rules": [
                    {
                        "name": "synthetic-invalid-rule",
                        "direction": "INGRESS",
                        "source_ranges": ["not-a-cidr"],
                        "allowed": [{"protocol": "tcp", "ports": ["22"]}],
                    }
                ]
            }
        )
        result = CheckRegistry([PublicAdminPortsCheck()]).run_all(client)[0]

        self.assertEqual(result.status, CheckStatus.NOT_ASSESSED)
