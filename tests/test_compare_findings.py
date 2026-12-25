"""Tests for the disposable-lab findings comparator."""

import json
import unittest
from string import Template
from typing import Any

from scripts.compare_findings import DEFAULT_EXPECTED, compare_findings


class CompareFindingsTests(unittest.TestCase):
    def setUp(self) -> None:
        with DEFAULT_EXPECTED.open(encoding="utf-8") as expected_file:
            self.expected: dict[str, Any] = json.load(expected_file)
        self.substitutions = {
            "bucket_name": "synthetic-posture-lab-bucket",
            "project_id": "synthetic-posture-lab",
            "project_number": "123456789012",
        }
        required_ids = [
            Template(value).substitute(self.substitutions)
            for value in self.expected["required_findings"]
        ]
        required_checks = set(self.expected["required_failing_checks"])
        results: list[dict[str, Any]] = []
        for check_id in (
            required_checks
            | set(self.expected["optional_checks"])
            | set(self.expected["clean_checks"])
        ):
            findings = [
                {"id": finding_id}
                for finding_id in required_ids
                if finding_id.split(":", maxsplit=1)[0] == check_id
            ]
            results.append(
                {
                    "check_id": check_id,
                    "status": "FAIL" if check_id in required_checks else "PASS",
                    "findings": findings,
                }
            )
        self.report = {"results": results}

    def test_expected_lab_findings_match(self) -> None:
        self.assertEqual(
            compare_findings(self.report, self.expected, self.substitutions),
            [],
        )

    def test_unassessed_check_fails_comparison(self) -> None:
        self.report["results"][0]["status"] = "NOT_ASSESSED"

        errors = compare_findings(self.report, self.expected, self.substitutions)

        self.assertTrue(any("NOT_ASSESSED" in error for error in errors))

    def test_unexpected_finding_fails_comparison(self) -> None:
        self.report["results"][0]["findings"].append(
            {"id": "unexpected.check:synthetic-resource"}
        )

        errors = compare_findings(self.report, self.expected, self.substitutions)

        self.assertTrue(any("Unexpected findings" in error for error in errors))

    def test_finding_attached_to_wrong_check_fails_comparison(self) -> None:
        bucket_result = next(
            result
            for result in self.report["results"]
            if result["check_id"] == "gcs.public_bucket_iam"
        )
        firewall_result = next(
            result
            for result in self.report["results"]
            if result["check_id"] == "compute.public_admin_ports"
        )
        misplaced = bucket_result["findings"].pop()
        firewall_result["findings"].append(misplaced)

        errors = compare_findings(self.report, self.expected, self.substitutions)

        self.assertTrue(any("does not belong to check" in error for error in errors))
