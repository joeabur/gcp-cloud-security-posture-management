"""Pass/fail tests using recorded synthetic provider responses."""

import unittest

from gcp_posture.checks import (
    PublicAccessPreventionCheck,
    PublicAdminPortsCheck,
    PublicBucketIamCheck,
)
from gcp_posture.models import CheckStatus
from gcp_posture.registry import CheckRegistry
from tests.recorded_client import RecordedClient


class CheckTests(unittest.TestCase):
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
